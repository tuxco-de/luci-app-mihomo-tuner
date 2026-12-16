#!/usr/bin/lua

-- Real-time Mihomo /logs?level=info watcher for MATCH-Guard
-- Uses native nixio TCP socket (zero persistent curl child process, zero secret in `ps`),
-- falling back to chmod-600 curl config only if nixio is unavailable.

package.path = "/usr/share/mihomo_tuner/?.lua;" .. package.path

local json = require "luci.jsonc"
local uci_mod = require "luci.model.uci"
local mt = require "mt_common"
local ok_nixio, nixio = pcall(require, "nixio")

local CONF = "mihomo_tuner"
local DATA_FILE = "/etc/mihomo_tuner/match_records.json"
local QUEUE_FILE = "/tmp/mt_match_queue.txt"
local GUARD_LUA = "/usr/share/mihomo_tuner/mt_match_guard.lua"

local DEDUP_WINDOW_SEC = 120
local TRIGGER_COOLDOWN_SEC = 3
local KNOWN_REFRESH_SEC = 45
local MAX_QUEUE_BYTES = 65536
local MAX_BUF_BYTES = 262144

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

local function append_queue(kind, key, port_num)
    local rf = io.open(QUEUE_FILE, "r")
    if rf then
        local sz = rf:seek("end") or 0
        rf:close()
        if sz >= MAX_QUEUE_BYTES then return false end
    end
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
    local port, secret = mt.get_oc_api_info(u)
    return oc_en and mg_en, probe_ip, port, secret
end

local seen_recent = {}
local seen_count = 0
local last_trigger_ts = 0
local known_dom, known_ip = load_known_records()
local proxy_servers = mt.load_proxy_server_domains(uci_mod.cursor())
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

local function handle_log_line(line, probe_ip_en)
    if not line or line == "" then return end
    local lline = line:lower()
    if not (lline:find("match match", 1, true) or lline:find("match final", 1, true)) then
        return
    end
    local obj = json.parse(line)
    local payload = (type(obj) == "table" and obj.payload) or line
    local kind, key, port_num = mt.parse_match_payload(payload)
    if not (kind and key and (kind == "domain" or probe_ip_en)) then
        return
    end

    local now = os.time()
    if (now - last_known_ts) >= KNOWN_REFRESH_SEC then
        known_dom, known_ip = load_known_records()
        proxy_servers = mt.load_proxy_server_domains(uci_mod.cursor())
        last_known_ts = now
    end

    -- Never capture subscription proxy server domains as MATCH fallback targets
    if kind == "domain" and proxy_servers[key] then
        return
    end

    local is_known = (kind == "domain" and known_dom[key]) or (kind == "ip" and known_ip[key])
    local cache_key = kind .. ":" .. key
    local prev_ts = seen_recent[cache_key] or 0

    if (not is_known) and (now - prev_ts) >= DEDUP_WINDOW_SEC then
        if not seen_recent[cache_key] then
            seen_count = seen_count + 1
        end
        seen_recent[cache_key] = now
        prune_seen(now)

        if append_queue(kind, key, port_num) then
            if (now - last_trigger_ts) >= TRIGGER_COOLDOWN_SEC then
                last_trigger_ts = now
                os.execute("/usr/bin/lua " .. mt.shell_quote(GUARD_LUA) .. " scan --from-watcher >/dev/null 2>&1 &")
            end
        end
    end
end

local function watch_via_nixio(port, secret, probe_ip_en)
    local sock = nixio.connect("127.0.0.1", tonumber(port))
    if not sock then return false end

    sock:setopt("socket", "keepalive", 1)
    sock:setopt("socket", "sndtimeo", 5)
    sock:setopt("socket", "rcvtimeo", 60)

    local req_lines = {
        "GET /logs?level=info HTTP/1.1",
        "Host: 127.0.0.1:" .. tostring(port),
        "Accept: */*",
        "Connection: close"
    }
    if secret and secret ~= "" then
        local clean_sec = tostring(secret):gsub("[\r\n]", "")
        req_lines[#req_lines + 1] = "Authorization: Bearer " .. clean_sec
    end
    local req = table.concat(req_lines, "\r\n") .. "\r\n\r\n"

    local sent = 0
    while sent < #req do
        -- nixio sock:send offset is 0-based; slice remaining substring directly to avoid off-by-one
        local n = sock:send(sent == 0 and req or req:sub(sent + 1))
        if not n or n <= 0 then
            sock:close()
            return false
        end
        sent = sent + n
    end

    local raw_buf = ""
    local body_buf = ""
    local headers_done = false
    local is_chunked = false
    local cur_probe_ip = probe_ip_en
    local eagain = nixio.const and nixio.const.EAGAIN
    local ewould = nixio.const and nixio.const.EWOULDBLOCK

    while true do
        local chunk, err_code = sock:recv(4096)
        if not chunk then
            if (eagain and err_code == eagain) or (ewould and err_code == ewould) then
                -- Idle read timeout: re-check UCI config so disable takes effect without waiting for restart
                local en, next_probe_ip, next_port, next_secret = get_runtime_cfg()
                if not en then
                    sock:close()
                    os.exit(0)
                end
                if next_port ~= port or next_secret ~= secret then
                    sock:close()
                    return true
                end
                cur_probe_ip = next_probe_ip
            else
                sock:close()
                return false
            end
        elseif chunk == "" then
            sock:close()
            return true
        else
            raw_buf = raw_buf .. chunk
            if #raw_buf > MAX_BUF_BYTES then
                sock:close()
                return false
            end

            if not headers_done then
                local hdr_end = raw_buf:find("\r\n\r\n", 1, true)
                if hdr_end then
                    local hdr_block = raw_buf:sub(1, hdr_end - 1)
                    local status_code = tonumber(hdr_block:match("^HTTP/%d+%.%d+%s+(%d+)")) or 0
                    if status_code ~= 200 then
                        sock:close()
                        return false
                    end
                    is_chunked = (hdr_block:lower():find("transfer%-encoding:%s*chunked") ~= nil)
                    raw_buf = raw_buf:sub(hdr_end + 4)
                    headers_done = true
                end
            end

            if headers_done then
                if is_chunked then
                    while true do
                        local crlf = raw_buf:find("\r\n", 1, true)
                        if not crlf then break end
                        local hex = raw_buf:sub(1, crlf - 1):match("^%s*([0-9a-fA-F]+)")
                        local clen = hex and tonumber(hex, 16)
                        if not clen then
                            sock:close()
                            return false
                        end
                        if clen == 0 then
                            sock:close()
                            return true
                        end
                        if #raw_buf < (crlf + clen + 3) then
                            break
                        end
                        body_buf = body_buf .. raw_buf:sub(crlf + 2, crlf + 1 + clen)
                        raw_buf = raw_buf:sub(crlf + clen + 4)
                    end
                else
                    body_buf = body_buf .. raw_buf
                    raw_buf = ""
                end

                while true do
                    local nl = body_buf:find("\n", 1, true)
                    if not nl then break end
                    local line = body_buf:sub(1, nl - 1):gsub("\r$", "")
                    body_buf = body_buf:sub(nl + 1)
                    handle_log_line(line, cur_probe_ip)
                end

                if #body_buf > MAX_BUF_BYTES then
                    body_buf = ""
                end
            end
        end
    end
end

local function watch_via_curl(port, secret, probe_ip_en)
    local auth_cfg = mt.create_auth_curl_cfg(secret)
    local auth_arg = auth_cfg and ("-K " .. mt.shell_quote(auth_cfg)) or ""
    local url = "http://127.0.0.1:" .. port .. "/logs?level=info"
    local cmd = "exec curl -s -N --no-buffer --connect-timeout 5 --keepalive-time 30 " .. auth_arg .. " " .. mt.shell_quote(url) .. " 2>/dev/null"
    local p = io.popen(cmd, "r")
    if p then
        for line in p:lines() do
            handle_log_line(line, probe_ip_en)
        end
        p:close()
    end
    if auth_cfg then os.remove(auth_cfg) end
end

while true do
    local enabled, probe_ip_en, port, secret = get_runtime_cfg()
    if not enabled then
        os.exit(0)
    end

    if ok_nixio and nixio and nixio.connect then
        watch_via_nixio(port, secret, probe_ip_en)
    else
        watch_via_curl(port, secret, probe_ip_en)
    end

    -- Stream closed (Mihomo reloading/restarting or not up yet); back off briefly and reconnect
    os.execute("sleep 3")
end
