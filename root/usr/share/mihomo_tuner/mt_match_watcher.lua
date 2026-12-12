#!/usr/bin/lua

-- Real-time Mihomo /logs?level=info watcher for MATCH-Guard
-- Captures short-lived blocked/SNI-RST MATCH connections (e.g. ~50ms TLS resets)
-- that periodic /connections snapshots miss, queues them, and triggers fast probing.

local json = require "luci.jsonc"
local uci_mod = require "luci.model.uci"

local CONF = "mihomo_tuner"
local DATA_FILE = "/etc/mihomo_tuner/match_records.json"
local QUEUE_FILE = "/tmp/mt_match_queue.txt"
local GUARD_LUA = "/usr/share/mihomo_tuner/mt_match_guard.lua"

local DEDUP_WINDOW_SEC = 120
local TRIGGER_COOLDOWN_SEC = 3
local KNOWN_REFRESH_SEC = 45

local function shell_quote(s)
    return "'" .. tostring(s or ""):gsub("'", "'\\''") .. "'"
end

local function is_private_or_reserved_ip(ip)
    if not ip or ip == "" then return true end
    local a, b = ip:match("^(%d+)%.(%d+)%.%d+%.%d+$")
    if a and b then
        a, b = tonumber(a), tonumber(b)
        if a == 0 or a == 10 or a == 127 then return true end
        if a == 100 and b >= 64 and b <= 127 then return true end
        if a == 169 and b == 254 then return true end
        if a == 172 and b >= 16 and b <= 31 then return true end
        if a == 192 and b == 168 then return true end
        if a == 198 and (b == 18 or b == 19) then return true end
        if a >= 224 then return true end
        return false
    end
    local lip = ip:lower()
    if lip == "::1" or lip == "::" or lip:match("^fe80:") or lip:match("^fc") or lip:match("^fd") or lip:match("^ff") then
        return true
    end
    return false
end

local function sanitize_domain(raw)
    if type(raw) ~= "string" then return nil end
    local d = raw:lower():gsub("^%s+", ""):gsub("%s+$", ""):gsub("%.$", "")
    if d == "" or #d > 253 or d:find("[^%w%.-]") then return nil end
    if d:match("^%d+%.%d+%.%d+%.%d+$") then return nil end
    if not d:match("^[a-z0-9][a-z0-9%-%.]*%.[a-z][a-z0-9%-]+$") then return nil end
    if d:find("%.%.") then return nil end
    if d:match("%.lan$") or d:match("%.local$") or d:match("%.internal$") or d:match("%.arpa$") or d:match("%.invalid$") then
        return nil
    end
    return d
end

local function sanitize_ip(raw)
    if type(raw) ~= "string" then return nil end
    local ip = raw:gsub("^%s+", ""):gsub("%s+$", "")
    if ip == "" or not ip:match("^[0-9a-fA-F%.:]+$") then return nil end
    if is_private_or_reserved_ip(ip) then return nil end
    return ip
end

local function load_known_records()
    local known_dom, known_ip = {}, {}
    local f = io.open(DATA_FILE, "r")
    if not f then return known_dom, known_ip end
    local raw = f:read("*a") or ""
    f:close()
    local parsed = json.parse(raw)
    if type(parsed) ~= "table" then return known_dom, known_ip end
    if type(parsed.domains) == "table" then
        for k, v in pairs(parsed.domains) do
            if type(v) == "table" and v.status and v.status ~= "pending" then
                known_dom[k] = true
            end
        end
    end
    if type(parsed.ips) == "table" then
        for k, v in pairs(parsed.ips) do
            if type(v) == "table" and v.status and v.status ~= "pending" then
                known_ip[k] = true
            end
        end
    end
    return known_dom, known_ip
end

local function parse_match_payload(payload)
    if type(payload) ~= "string" then return nil end
    -- Example:
    --   [TCP] 100.65.165.194:49866 --> www.nodeseek.com:443 match Match using 🐟 漏网之鱼[DIRECT]
    --   [UDP] 192.168.100.171:51234 --> [2606:4700::1]:443 match Match using DIRECT
    local dst = payload:match("%-%->%s+([^%s]+)%s+match%s+[Mm][Aa][Tt][Cc][Hh]")
        or payload:match("%-%->%s+([^%s]+)%s+match%s+[Ff][Ii][Nn][Aa][Ll]")
    if not dst or dst == "" then return nil end

    local host, port_str
    host, port_str = dst:match("^%[([^%]]+)%]:(%d+)$")
    if not host then
        host, port_str = dst:match("^(.+):(%d+)$")
    end
    if not host then
        host = dst
        port_str = "443"
    end

    local port_num = tonumber(port_str) or 443
    local dom = sanitize_domain(host)
    if dom then
        return "domain", dom, port_num
    end
    local ip = sanitize_ip(host)
    if ip then
        return "ip", ip, port_num
    end
    return nil
end

local function append_queue(kind, key, port_num)
    local f = io.open(QUEUE_FILE, "a")
    if not f then return false end
    f:write(string.format("%s\t%s\t%d\n", kind, key, tonumber(port_num) or 443))
    f:close()
    return true
end

local function get_runtime_cfg()
    local u = uci_mod.cursor()
    local oc_en = (u:get(CONF, "config", "oc_enable") or "1") == "1"
    local mg_en = (u:get(CONF, "config", "match_guard_enable") or "1") == "1"
    local probe_ip = (u:get(CONF, "config", "match_probe_ip") or "1") == "1"
    local port = u:get("openclash", "config", "cn_port") or "9090"
    if not tostring(port):match("^%d+$") then port = "9090" end
    local secret = u:get("openclash", "config", "dashboard_password") or ""
    return oc_en and mg_en, probe_ip, port, secret
end

local seen_recent = {}
local seen_count = 0
local last_trigger_ts = 0
local known_dom, known_ip = load_known_records()
local last_known_ts = os.time()

local function prune_seen(now)
    if seen_count < 1500 then return end
    local next_seen, cnt = {}, 0
    for k, ts in pairs(seen_recent) do
        if (now - ts) < DEDUP_WINDOW_SEC then
            next_seen[k] = ts
            cnt = cnt + 1
        end
    end
    seen_recent = next_seen
    seen_count = cnt
end

while true do
    local enabled, probe_ip_en, port, secret = get_runtime_cfg()
    if not enabled then
        os.exit(0)
    end

    local auth = (secret ~= "") and ("-H " .. shell_quote("Authorization: Bearer " .. secret)) or ""
    local url = "http://127.0.0.1:" .. port .. "/logs?level=info"
    local cmd = "exec curl -s -N --no-buffer --connect-timeout 5 --keepalive-time 30 " .. auth .. " " .. shell_quote(url) .. " 2>/dev/null"

    local p = io.popen(cmd, "r")
    if p then
        for line in p:lines() do
            if line:find("match Match", 1, true) or line:find("match Final", 1, true) then
                local obj = json.parse(line)
                local payload = (type(obj) == "table" and obj.payload) or line
                local kind, key, port_num = parse_match_payload(payload)
                if kind and key and (kind == "domain" or probe_ip_en) then
                    local now = os.time()
                    if (now - last_known_ts) >= KNOWN_REFRESH_SEC then
                        known_dom, known_ip = load_known_records()
                        last_known_ts = now
                    end

                    local is_known = (kind == "domain" and known_dom[key]) or (kind == "ip" and known_ip[key])
                    local cache_key = kind .. ":" .. key
                    local prev_ts = seen_recent[cache_key] or 0

                    if (not is_known) and (now - prev_ts) >= DEDUP_WINDOW_SEC then
                        seen_recent[cache_key] = now
                        seen_count = seen_count + 1
                        prune_seen(now)

                        if append_queue(kind, key, port_num) then
                            if (now - last_trigger_ts) >= TRIGGER_COOLDOWN_SEC then
                                last_trigger_ts = now
                                os.execute("/usr/bin/lua " .. shell_quote(GUARD_LUA) .. " scan --from-watcher >/dev/null 2>&1 &")
                            end
                        end
                    end
                end
            end
        end
        p:close()
    end

    -- Stream closed (Mihomo reloading/restarting or not up yet); back off briefly and reconnect
    os.execute("sleep 3")
end
