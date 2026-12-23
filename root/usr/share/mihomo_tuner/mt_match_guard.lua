#!/usr/bin/lua

package.path = "/usr/share/mihomo_tuner/?.lua;" .. package.path

local json = require "luci.jsonc"
local uci = require "luci.model.uci".cursor()
local mt = require "mt_common"

local CONF = "mihomo_tuner"
local LOGFILE = "/var/log/mihomo_tuner.log"
local DATA_DIR = "/etc/mihomo_tuner"
local DATA_FILE = "/etc/mihomo_tuner/match_records.json"
local QUEUE_FILE = "/tmp/mt_match_queue.txt"
local LOCK_DIR = "/var/run/mt_match_guard.lock.d"
local GUARD_LUA = "/usr/share/mihomo_tuner/mt_match_guard.lua"
local RP_DIR = "/etc/openclash/rule_provider"
local RP_PROXY_DOM = RP_DIR .. "/mt_match_proxy.yaml"
local RP_PROXY_IP  = RP_DIR .. "/mt_match_proxy_ip.yaml"
local RP_DIRECT_DOM = RP_DIR .. "/mt_match_direct.yaml"

local MAX_DOMAINS = 1000
local MAX_IPS = 300
local MAX_PROBES_PER_RUN = 15
local MAX_REPROBE_PER_RUN = 45
local PROBE_CONCURRENCY = 5
local REPROBE_INTERVAL_SEC = 86400 -- 24h
local HIT_FLUSH_INTERVAL_SEC = 1800 -- throttle pure hit-count flash writes to 30m

local shell_quote = mt.shell_quote
local is_private_or_reserved_ip = mt.is_private_or_reserved_ip
local sanitize_domain = mt.sanitize_domain
local sanitize_ip = mt.sanitize_ip
local get_self_pid = mt.get_self_pid

local function trim_log()
    local f = io.open(LOGFILE, "r")
    if not f then return end
    local lines = {}
    for line in f:lines() do lines[#lines + 1] = line end
    f:close()
    if #lines > 600 then
        local out = io.open(LOGFILE .. ".tmp", "w")
        if out then
            for i = #lines - 399, #lines do out:write(lines[i], "\n") end
            out:close()
            os.rename(LOGFILE .. ".tmp", LOGFILE)
        end
    end
end

local function log(msg)
    local line = string.format("[%s] [漏网优化] %s\n", os.date("%Y-%m-%d %H:%M:%S"), msg)
    local f = io.open(LOGFILE, "a")
    if f then
        f:write(line)
        f:close()
    end
end

local function api_request(method, path, body)
    return mt.api_request(uci, method, path, body, 4)
end

local PROBE_LISTENER_PORT = "17899"

local function is_probe_listener_up()
    return mt.exec_ok("netstat -tln 2>/dev/null | grep -q '127\\.0\\.0\\.1:" .. PROBE_LISTENER_PORT .. "[[:space:]]'")
end

-- Create a chmod-600 curl proxy config so proxy auth never leaks into process args
-- Prefers the dedicated loopback probe listener (pinned directly to proxy target, bypassing MATCH,DIRECT)
local function create_proxy_cfg()
    local port
    if is_probe_listener_up() then
        port = PROBE_LISTENER_PORT
    else
        port = uci:get("openclash", "config", "mixed_port")
            or uci:get("openclash", "config", "http_port")
            or "7893"
        if not tostring(port):match("^%d+$") then port = "7893" end
    end

    local user, pass = "", ""
    uci:foreach("openclash", "authentication", function(s)
        if (s.enabled or "0") == "1" and user == "" and s.username and s.username ~= "" then
            user = tostring(s.username)
            pass = tostring(s.password or "")
        end
    end)

    local cfg_path = string.format("/tmp/.mt_mg_proxy_%d_%d.cfg", os.time(), math.random(1000, 9999))
    local f = io.open(cfg_path, "w")
    if not f then return nil end
    f:write(string.format('proxy = "http://127.0.0.1:%s"\n', port))
    if user ~= "" then
        local esc_u = user:gsub('\\', '\\\\'):gsub('"', '\\"')
        local esc_p = pass:gsub('\\', '\\\\'):gsub('"', '\\"')
        f:write(string.format('proxy-user = "%s:%s"\n', esc_u, esc_p))
    end
    f:close()
    os.execute("chmod 600 " .. shell_quote(cfg_path) .. " 2>/dev/null")
    return cfg_path
end

local function load_records()
    local empty = { domains = {}, ips = {}, updated_at = "" }
    local f = io.open(DATA_FILE, "r")
    if not f then return empty end
    local raw = f:read("*a") or ""
    f:close()
    local parsed = json.parse(raw)
    if type(parsed) ~= "table" then return empty end
    parsed.domains = type(parsed.domains) == "table" and parsed.domains or {}
    parsed.ips = type(parsed.ips) == "table" and parsed.ips or {}
    return parsed
end

local function prune_table(tbl, limit)
    local keys = {}
    for k, v in pairs(tbl) do
        keys[#keys + 1] = {
            k = k,
            keep_prio = (v.locked and 4) or (v.action == "proxy" and 3) or (v.status == "pending" and 2) or (v.action == "direct" and 1) or 0,
            ts = v.last_seen_ts or 0
        }
    end
    if #keys <= limit then return end
    table.sort(keys, function(a, b)
        if a.keep_prio ~= b.keep_prio then return a.keep_prio > b.keep_prio end
        return a.ts > b.ts
    end)
    for i = limit + 1, #keys do
        tbl[keys[i].k] = nil
    end
end

local function save_records(data)
    os.execute("mkdir -p " .. shell_quote(DATA_DIR) .. " 2>/dev/null")
    prune_table(data.domains, MAX_DOMAINS)
    prune_table(data.ips, MAX_IPS)
    local now_ts = os.time()
    data.updated_at = os.date("%Y-%m-%d %H:%M:%S", now_ts)
    data.saved_ts = now_ts

    local tmp = DATA_FILE .. ".tmp." .. get_self_pid()
    local f = io.open(tmp, "w")
    if not f then return false end
    f:write(json.stringify(data, true) or "{}")
    f:close()
    os.rename(tmp, DATA_FILE)
    return true
end

local function has_nobody()
    local f = io.open("/etc/passwd", "r")
    if not f then return false end
    local ok = false
    for line in f:lines() do
        if line:match("^nobody:") then ok = true; break end
    end
    f:close()
    return ok and mt.exec_ok("command -v su >/dev/null 2>&1")
end

local USE_NOBODY = has_nobody()

-- Resolve public IPv4 via domestic DNS (bypasses OpenClash Fake-IP)
local function resolve_domestic_v4(dom)
    for _, srv in ipairs({ "223.5.5.5", "119.29.29.29" }) do
        local p = io.popen("nslookup " .. shell_quote(dom) .. " " .. srv .. " 2>/dev/null")
        if p then
            local out = p:read("*a") or ""
            p:close()
            local in_ans = false
            for line in out:gmatch("[^\r\n]+") do
                if line:match("^Name:") then
                    in_ans = true
                elseif in_ans then
                    local ip = line:match("^Address%s*%d*:%s*(%d+%.%d+%.%d+%.%d+)")
                    if ip and ip ~= srv and not is_private_or_reserved_ip(ip) then
                        return ip
                    end
                end
            end
        end
    end
    return nil
end

-- Run direct & proxy commands concurrently and return both outputs
local function run_dual_cmds(direct_cmd, proxy_cmd)
    local pid = get_self_pid()
    local df = "/tmp/.mt_p_dir_" .. pid
    local pf = "/tmp/.mt_p_prx_" .. pid
    local parts = {}
    if direct_cmd then
        local full_d = USE_NOBODY and ("su -s /bin/sh nobody -c " .. shell_quote(direct_cmd)) or direct_cmd
        parts[#parts + 1] = "(" .. full_d .. " 2>/dev/null > " .. shell_quote(df) .. ") &"
    end
    if proxy_cmd then
        parts[#parts + 1] = "(" .. proxy_cmd .. " 2>/dev/null > " .. shell_quote(pf) .. ") &"
    end
    if #parts > 0 then
        parts[#parts + 1] = "wait"
        os.execute(table.concat(parts, " "))
    end
    local d_out, p_out = "", ""
    if direct_cmd then
        local f = io.open(df, "r")
        if f then d_out = f:read("*a") or ""; f:close() end
        os.remove(df)
    end
    if proxy_cmd then
        local f = io.open(pf, "r")
        if f then p_out = f:read("*a") or ""; f:close() end
        os.remove(pf)
    end
    return d_out, p_out
end

local function is_proxy_http_ok(code)
    local c = tonumber(code) or 0
    if c < 100 then return false end
    -- Exclude proxy auth (407), proxy/gateway dial failures (502/504), and CF origin-unreachable errors (522-524)
    if c == 407 or c == 502 or c == 504 or c == 522 or c == 523 or c == 524 then
        return false
    end
    return true
end

-- Dual-path probe for domain: supports 443/8443 HTTPS, 80/8080 HTTP, and non-HTTP TCP ports
local function probe_domain(dom, ports, proxy_cfg)
    local pub_ip = resolve_domestic_v4(dom)
    local direct_code = 0
    local proxy_code = 0

    local has_443, has_80 = false, false
    local primary_port = 443
    if type(ports) == "table" and #ports > 0 then
        primary_port = tonumber(ports[1]) or 443
        for _, pt in ipairs(ports) do
            local n = tonumber(pt)
            if n == 443 then has_443 = true end
            if n == 80 then has_80 = true end
        end
    else
        has_443 = true
    end

    if has_443 or primary_port == 443 or primary_port == 8443 or primary_port == 80 or primary_port == 8080 then
        local port = has_443 and 443 or primary_port
        local scheme = (port == 80 or port == 8080) and "http" or "https"
        local url = (port == 443 or port == 80)
            and (scheme .. "://" .. dom .. "/")
            or string.format("%s://%s:%d/", scheme, dom, port)

        local dcmd = pub_ip and string.format(
            "curl -s -o /dev/null -m 4 --resolve %s -w '%%{http_code}' %s",
            shell_quote(dom .. ":" .. tostring(port) .. ":" .. pub_ip),
            shell_quote(url)
        ) or nil
        local pcmd = proxy_cfg and string.format(
            "curl -s -o /dev/null -m 5 --proxytunnel -K %s -w '%%{http_code}' %s",
            shell_quote(proxy_cfg),
            shell_quote(url)
        ) or nil

        local d_out, p_out = run_dual_cmds(dcmd, pcmd)
        direct_code = tonumber(d_out:match("(%d+)")) or 0
        proxy_code = tonumber(p_out:match("(%d+)")) or 0

        -- Fallback to HTTP 80 if 443 failed and port 80 was observed
        if port == 443 and has_80 and (direct_code == 0 or not is_proxy_http_ok(proxy_code)) then
            local fdcmd = (pub_ip and direct_code == 0) and string.format(
                "curl -s -o /dev/null -m 4 --resolve %s -w '%%{http_code}' %s",
                shell_quote(dom .. ":80:" .. pub_ip),
                shell_quote("http://" .. dom .. "/")
            ) or nil
            local fpcmd = (proxy_cfg and not is_proxy_http_ok(proxy_code)) and string.format(
                "curl -s -o /dev/null -m 5 --proxytunnel -K %s -w '%%{http_code}' %s",
                shell_quote(proxy_cfg),
                shell_quote("http://" .. dom .. "/")
            ) or nil
            local fd_out, fp_out = run_dual_cmds(fdcmd, fpcmd)
            if fdcmd then
                local dc2 = tonumber(fd_out:match("(%d+)")) or 0
                if dc2 > 0 then direct_code = dc2 end
            end
            if fpcmd then
                local pc2 = tonumber(fp_out:match("(%d+)")) or 0
                if is_proxy_http_ok(pc2) then proxy_code = pc2 end
            end
        end
    else
        -- Arbitrary non-HTTP TCP port on domain: TCP connect vs proxy CONNECT tunnel
        local dcmd = pub_ip and string.format(
            "curl -g -s -o /dev/null --connect-timeout 3 -m 3 -w '%%{time_connect}' %s",
            shell_quote("telnet://" .. pub_ip .. ":" .. tostring(primary_port))
        ) or nil
        local pcmd = proxy_cfg and string.format(
            "curl -g -s -o /dev/null -K %s --connect-timeout 4 -m 4 --proxytunnel -w '%%{http_connect}' %s",
            shell_quote(proxy_cfg),
            shell_quote("telnet://" .. dom .. ":" .. tostring(primary_port))
        ) or nil
        local d_out, p_out = run_dual_cmds(dcmd, pcmd)
        local tc = tonumber(d_out:match("([%d%.]+)")) or 0
        local hc = tonumber(p_out:match("(%d+)")) or 0
        direct_code = (tc > 0) and 200 or 0
        proxy_code = (hc == 200) and 200 or 0
    end

    local direct_ok = (direct_code >= 100)
    local proxy_ok = is_proxy_http_ok(proxy_code)
    return direct_ok, proxy_ok, direct_code, proxy_code, pub_ip
end

-- Dual-path probe for pure IP (runs direct & proxy concurrently)
local function probe_ip(ip, ports, proxy_cfg)
    local port = tonumber((ports and ports[1]) or 443) or 443
    local is_v6 = (ip:find(":") ~= nil)
    local host_ip = is_v6 and ("[" .. ip .. "]") or ip
    local direct_ok, proxy_ok = false, false

    if port == 443 or port == 8443 or port == 80 or port == 8080 then
        local scheme = (port == 80 or port == 8080) and "http" or "https"
        local url = string.format("%s://%s:%d/", scheme, host_ip, port)
        local dcmd = string.format("curl -g -s -o /dev/null -m 4 -k -w '%%{http_code}' %s", shell_quote(url))
        local pcmd = proxy_cfg and string.format("curl -g -s -o /dev/null -m 5 -k --proxytunnel -K %s -w '%%{http_code}' %s",
            shell_quote(proxy_cfg), shell_quote(url)) or nil
        local d_out, p_out = run_dual_cmds(dcmd, pcmd)
        local dc = tonumber(d_out:match("(%d+)")) or 0
        local pc = tonumber(p_out:match("(%d+)")) or 0
        direct_ok = (dc >= 100)
        proxy_ok = is_proxy_http_ok(pc)
    else
        local dcmd = string.format("curl -g -s -o /dev/null --connect-timeout 3 -m 3 -w '%%{time_connect}' %s",
            shell_quote("telnet://" .. host_ip .. ":" .. tostring(port)))
        local pcmd = proxy_cfg and string.format("curl -g -s -o /dev/null -K %s --connect-timeout 4 -m 4 --proxytunnel -w '%%{http_connect}' %s",
            shell_quote(proxy_cfg), shell_quote("telnet://" .. host_ip .. ":" .. tostring(port))) or nil
        local d_out, p_out = run_dual_cmds(dcmd, pcmd)
        local tc = tonumber(d_out:match("([%d%.]+)")) or 0
        local hc = tonumber(p_out:match("(%d+)")) or 0
        direct_ok = (tc > 0)
        proxy_ok = (hc == 200)
    end

    return direct_ok, proxy_ok
end

local function cmd_probe_item(kind, key, ports_csv, proxy_cfg, out_file)
    local ports = {}
    for p in tostring(ports_csv or ""):gmatch("%d+") do
        ports[#ports + 1] = tonumber(p)
    end
    local cfg = (proxy_cfg and proxy_cfg ~= "") and proxy_cfg or nil
    local res
    if kind == "ip" then
        local d_ok, p_ok = probe_ip(key, ports, cfg)
        res = { kind = "ip", key = key, d_ok = d_ok, p_ok = p_ok }
    else
        local d_ok, p_ok, d_code, p_code, pub_ip = probe_domain(key, ports, cfg)
        res = { kind = "domain", key = key, d_ok = d_ok, p_ok = p_ok, d_code = d_code, p_code = p_code, pub_ip = pub_ip or "" }
    end
    local f = io.open(out_file, "w")
    if f then
        f:write(json.stringify(res) or "{}")
        f:close()
    end
end

local function write_yaml_provider(path, items, placeholder)
    os.execute("mkdir -p " .. shell_quote(RP_DIR) .. " 2>/dev/null")
    table.sort(items)
    local tmp = path .. ".tmp." .. get_self_pid()
    local f = io.open(tmp, "w")
    if not f then return false end
    f:write("# Auto-generated by Mihomo Tuner (MATCH Guard)\n")
    f:write("payload:\n")
    if #items > 0 then
        for _, v in ipairs(items) do
            f:write(string.format("  - '%s'\n", v))
        end
    else
        f:write(string.format("  - '%s'\n", placeholder))
    end
    f:close()
    os.rename(tmp, path)
    return true
end

local function sync_dynamic_providers(data)
    local auto_direct = (uci:get(CONF, "config", "match_auto_direct") or "0") == "1"

    local proxy_doms, proxy_ips, direct_doms = {}, {}, {}
    for dom, rec in pairs(data.domains) do
        if rec.action == "proxy" then
            proxy_doms[#proxy_doms + 1] = dom
        elseif rec.action == "direct" and (rec.locked or auto_direct) then
            direct_doms[#direct_doms + 1] = dom
        end
    end
    for ip, rec in pairs(data.ips) do
        if rec.action == "proxy" then
            local cidr = ip:find(":") and (ip .. "/128") or (ip .. "/32")
            proxy_ips[#proxy_ips + 1] = cidr
        end
    end

    write_yaml_provider(RP_PROXY_DOM, proxy_doms, "mt-match-empty.invalid")
    write_yaml_provider(RP_PROXY_IP, proxy_ips, "198.51.100.254/32")
    write_yaml_provider(RP_DIRECT_DOM, direct_doms, "mt-match-direct-empty.invalid")

    -- Zero-downtime hot reload via Mihomo PUT /providers/rules/<name>
    local c1 = api_request("PUT", "/providers/rules/mt_match_proxy", "")
    local c2 = api_request("PUT", "/providers/rules/mt_match_proxy_ip", "")
    local c3 = api_request("PUT", "/providers/rules/mt_match_direct", "")

    local registered = (c1 >= 200 and c1 < 300)
    if not registered then
        -- First-time registration in runtime YAML if match_guard_enable == 1
        local mg_en = (uci:get(CONF, "config", "match_guard_enable") or "1") == "1"
        local oc_en = (uci:get(CONF, "config", "oc_enable") or "1") == "1"
        if mg_en and oc_en then
            os.execute("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1")
            c1 = api_request("PUT", "/providers/rules/mt_match_proxy", "")
            registered = (c1 >= 200 and c1 < 300)
        end
    else
        api_request("POST", "/cache/dns/flush", "")
    end

    return {
        proxy_domains = #proxy_doms,
        proxy_ips = #proxy_ips,
        direct_domains = #direct_doms,
        hot_reloaded = registered,
        codes = { proxy = c1, ip = c2, direct = c3 }
    }
end

local lock_held = false

local function acquire_lock(wait_sec)
    if mt.acquire_dir_lock(LOCK_DIR, wait_sec) then
        lock_held = true
        return true
    end
    return false
end

local function release_lock()
    if not lock_held then return end
    lock_held = false
    mt.release_dir_lock(LOCK_DIR)
end

local function add_port(rec, port_num)
    if not port_num or port_num <= 0 then return false end
    rec.ports = type(rec.ports) == "table" and rec.ports or {}
    for _, pt in ipairs(rec.ports) do
        if tonumber(pt) == port_num then return false end
    end
    if #rec.ports < 5 then
        rec.ports[#rec.ports + 1] = port_num
        return true
    end
    return false
end

local function record_match_hit(data, kind, key, dst_ip, port_num, now_str, now_ts)
    if kind == "domain" then
        local rec = data.domains[key]
        local is_new = false
        local struct_changed = false
        if not rec then
            rec = {
                hits = 0,
                ports = {},
                last_ip = "",
                first_seen = now_str,
                last_seen = now_str,
                last_seen_ts = now_ts,
                last_probe = "",
                last_probe_ts = 0,
                direct_code = 0,
                proxy_code = 0,
                status = "pending",
                action = "none",
                locked = false
            }
            data.domains[key] = rec
            is_new = true
            struct_changed = true
        end
        rec.hits = (rec.hits or 0) + 1
        rec.last_seen = now_str
        rec.last_seen_ts = now_ts
        if dst_ip and dst_ip ~= "" then
            if rec.last_ip == "" then struct_changed = true end
            rec.last_ip = dst_ip
        end
        if add_port(rec, port_num) then struct_changed = true end
        return is_new, struct_changed
    elseif kind == "ip" then
        local rec = data.ips[key]
        local is_new = false
        local struct_changed = false
        if not rec then
            rec = {
                hits = 0,
                ports = {},
                first_seen = now_str,
                last_seen = now_str,
                last_seen_ts = now_ts,
                last_probe = "",
                last_probe_ts = 0,
                direct_ok = false,
                proxy_ok = false,
                status = "pending",
                action = "none",
                locked = false
            }
            data.ips[key] = rec
            is_new = true
            struct_changed = true
        end
        rec.hits = (rec.hits or 0) + 1
        rec.last_seen = now_str
        rec.last_seen_ts = now_ts
        if add_port(rec, port_num) then struct_changed = true end
        return is_new, struct_changed
    end
    return false, false
end

local function purge_proxy_server_records(data, proxy_servers)
    local purged = 0
    local rules_changed = false
    if type(data) ~= "table" or type(data.domains) ~= "table" or type(proxy_servers) ~= "table" then
        return 0, false
    end
    for dom, rec in pairs(data.domains) do
        if proxy_servers[dom] then
            if type(rec) == "table" and (rec.action == "proxy" or rec.action == "direct") then
                rules_changed = true
            end
            data.domains[dom] = nil
            purged = purged + 1
        end
    end
    return purged, rules_changed
end

local function drain_watcher_queue(data, now_str, now_ts, proxy_servers)
    local work_file = QUEUE_FILE .. ".work." .. get_self_pid()
    if not os.rename(QUEUE_FILE, work_file) then
        return 0, 0, false, false
    end
    local cap_doms, cap_ips = 0, 0
    local struct_changed, hit_bumped = false, false
    local f = io.open(work_file, "r")
    if f then
        for line in f:lines() do
            local kind, raw_key, raw_port = line:match("^([^\t]+)\t([^\t]+)\t?(%d*)$")
            local port_num = tonumber(raw_port) or 443
            if kind == "domain" then
                local dom = sanitize_domain(raw_key)
                if dom and not (proxy_servers and proxy_servers[dom]) then
                    local is_new, sc = record_match_hit(data, "domain", dom, "", port_num, now_str, now_ts)
                    hit_bumped = true
                    if is_new then cap_doms = cap_doms + 1 end
                    if sc then struct_changed = true end
                end
            elseif kind == "ip" then
                local ip = sanitize_ip(raw_key)
                if ip then
                    local is_new, sc = record_match_hit(data, "ip", ip, ip, port_num, now_str, now_ts)
                    hit_bumped = true
                    if is_new then cap_ips = cap_ips + 1 end
                    if sc then struct_changed = true end
                end
            end
        end
        f:close()
    end
    os.remove(work_file)
    return cap_doms, cap_ips, struct_changed, hit_bumped
end

-- Close lingering DIRECT connections for newly promoted proxy targets so browser reconnects immediately via proxy
local function close_direct_conns_for(targets)
    if type(targets) ~= "table" or #targets == 0 then return 0 end
    local set = {}
    for _, t in ipairs(targets) do set[tostring(t):lower()] = true end
    local code, raw = api_request("GET", "/connections")
    if code ~= 200 then return 0 end
    local cdata = json.parse(raw)
    if type(cdata) ~= "table" or type(cdata.connections) ~= "table" then return 0 end
    local closed = 0
    for _, c in ipairs(cdata.connections) do
        local chains = c.chains or {}
        local is_direct = false
        for _, ch in ipairs(chains) do
            if tostring(ch):upper() == "DIRECT" then is_direct = true; break end
        end
        if is_direct and c.id then
            local meta = c.metadata or {}
            local h = tostring(meta.host or ""):lower()
            local ip = tostring(meta.destinationIP or ""):lower()
            if (h ~= "" and set[h]) or (ip ~= "" and set[ip]) then
                local dc = api_request("DELETE", "/connections/" .. tostring(c.id))
                if dc >= 200 and dc < 300 then closed = closed + 1 end
            end
        end
    end
    return closed
end

local function cmd_scan(args)
    local reprobe_all = false
    local from_watcher = false
    for _, a in ipairs(args) do
        if a == "--reprobe-all" then reprobe_all = true
        elseif a == "--from-watcher" then from_watcher = true end
    end

    if not acquire_lock() then
        io.write(json.stringify({ status = "busy", message = "已有漏网流量扫描任务在运行" }))
        return
    end

    if from_watcher then
        -- Brief 1s coalesce window to batch sub-resources triggered during the same page load
        os.execute("sleep 1")
    end

    local ok, err = pcall(function()
        trim_log()
        local data = load_records()
        local now_str = os.date("%Y-%m-%d %H:%M:%S")
        local now_ts = os.time()

        local auto_direct = (uci:get(CONF, "config", "match_auto_direct") or "0") == "1"
        local probe_ips_en = (uci:get(CONF, "config", "match_probe_ip") or "1") == "1"
        local proxy_servers = mt.load_proxy_server_domains(uci)

        -- 0. Purge any subscription proxy server domains that must never enter MATCH dynamic rules
        local purged_cnt, purged_rules_changed = purge_proxy_server_records(data, proxy_servers)

        -- 1a. Drain real-time MATCH log stream queue (captures millisecond SNI-RST / short connections)
        local captured_doms, captured_ips, dirty_struct, hits_bumped = drain_watcher_queue(data, now_str, now_ts, proxy_servers)
        if purged_cnt > 0 then dirty_struct = true end

        -- 1b. Also snapshot active MATCH connections from Mihomo API (long-lived connections fallback)
        local code, raw = api_request("GET", "/connections")
        if code == 200 then
            local cdata = json.parse(raw)
            if type(cdata) == "table" and type(cdata.connections) == "table" then
                for _, c in ipairs(cdata.connections) do
                    local r = tostring(c.rule or ""):lower()
                    local is_match = (r == "match" or r == "final")

                    if is_match then
                        local meta = c.metadata or {}
                        local dom = sanitize_domain(meta.host or "")
                        local dst_ip = sanitize_ip(meta.destinationIP or "")
                        local port_num = tonumber(meta.destinationPort or 0) or 0

                        if dom and not proxy_servers[dom] then
                            local is_new, sc = record_match_hit(data, "domain", dom, dst_ip, port_num, now_str, now_ts)
                            hits_bumped = true
                            if is_new then captured_doms = captured_doms + 1 end
                            if sc then dirty_struct = true end
                        elseif dst_ip then
                            local is_new, sc = record_match_hit(data, "ip", dst_ip, dst_ip, port_num, now_str, now_ts)
                            hits_bumped = true
                            if is_new then captured_ips = captured_ips + 1 end
                            if sc then dirty_struct = true end
                        end
                    end
                end
            end
        end

        -- 2. Collect candidates needing dual-path probe
        local to_probe_doms, to_probe_ips = {}, {}
        for dom, rec in pairs(data.domains) do
            if not rec.locked and rec.status ~= "ignored" then
                local age = now_ts - (rec.last_probe_ts or 0)
                if reprobe_all or rec.status == "pending" or age > REPROBE_INTERVAL_SEC then
                    to_probe_doms[#to_probe_doms + 1] = { key = dom, rec = rec, prio = (rec.status == "pending" and 2 or 1) }
                end
            end
        end
        if probe_ips_en then
            for ip, rec in pairs(data.ips) do
                if not rec.locked and rec.status ~= "ignored" then
                    local age = now_ts - (rec.last_probe_ts or 0)
                    if reprobe_all or rec.status == "pending" or age > REPROBE_INTERVAL_SEC then
                        to_probe_ips[#to_probe_ips + 1] = { key = ip, rec = rec, prio = (rec.status == "pending" and 2 or 1) }
                    end
                end
            end
        end

        table.sort(to_probe_doms, function(a, b)
            if a.prio ~= b.prio then return a.prio > b.prio end
            return (a.rec.hits or 0) > (b.rec.hits or 0)
        end)
        table.sort(to_probe_ips, function(a, b)
            if a.prio ~= b.prio then return a.prio > b.prio end
            return (a.rec.hits or 0) > (b.rec.hits or 0)
        end)

        local probed_count = 0
        local newly_proxied = {}
        local rules_changed = purged_rules_changed
        local max_probes = reprobe_all and MAX_REPROBE_PER_RUN or MAX_PROBES_PER_RUN

        local probe_queue = {}
        for _, item in ipairs(to_probe_doms) do
            if #probe_queue >= max_probes then break end
            probe_queue[#probe_queue + 1] = { kind = "domain", key = item.key, rec = item.rec }
        end
        for _, item in ipairs(to_probe_ips) do
            if #probe_queue >= max_probes then break end
            probe_queue[#probe_queue + 1] = { kind = "ip", key = item.key, rec = item.rec }
        end

        if #probe_queue > 0 then
            local proxy_cfg = create_proxy_cfg()
            local batch_pid = get_self_pid()
            local idx = 1
            while idx <= #probe_queue do
                local batch_end = math.min(idx + PROBE_CONCURRENCY - 1, #probe_queue)
                local cmds = {}
                local out_files = {}
                for b = idx, batch_end do
                    local q = probe_queue[b]
                    local out_f = string.format("/tmp/.mt_pr_%s_%d.json", batch_pid, b)
                    out_files[b] = out_f
                    local ports_str = {}
                    for _, pt in ipairs(q.rec.ports or {}) do
                        ports_str[#ports_str + 1] = tostring(pt)
                    end
                    cmds[#cmds + 1] = string.format(
                        "(/usr/bin/lua %s _probe_item %s %s %s %s %s >/dev/null 2>&1) &",
                        shell_quote(GUARD_LUA),
                        shell_quote(q.kind),
                        shell_quote(q.key),
                        shell_quote(table.concat(ports_str, ",")),
                        shell_quote(proxy_cfg or ""),
                        shell_quote(out_f)
                    )
                end
                cmds[#cmds + 1] = "wait"
                os.execute(table.concat(cmds, " "))

                for b = idx, batch_end do
                    local q = probe_queue[b]
                    local out_f = out_files[b]
                    local rf = io.open(out_f, "r")
                    local parsed = nil
                    if rf then
                        parsed = json.parse(rf:read("*a") or "")
                        rf:close()
                    end
                    os.remove(out_f)

                    if type(parsed) == "table" then
                        probed_count = probed_count + 1
                        local prev_action = q.rec.action
                        q.rec.last_probe = now_str
                        q.rec.last_probe_ts = now_ts

                        if q.kind == "domain" then
                            local d_ok = parsed.d_ok and true or false
                            local p_ok = parsed.p_ok and true or false
                            local d_code = tonumber(parsed.d_code) or 0
                            local p_code = tonumber(parsed.p_code) or 0
                            local pub_ip = tostring(parsed.pub_ip or "")
                            q.rec.direct_code = d_code
                            q.rec.proxy_code = p_code
                            if pub_ip ~= "" and q.rec.last_ip == "" then q.rec.last_ip = pub_ip end

                            if (not d_ok) and p_ok then
                                q.rec.status = "proxy_only"
                                q.rec.action = "proxy"
                                if prev_action ~= "proxy" then
                                    newly_proxied[#newly_proxied + 1] = q.key
                                    log(string.format("发现需代理漏网域名: %s (直连:%d, 代理:%d) -> 自动加入动态代理规则集", q.key, d_code, p_code))
                                end
                            elseif d_ok then
                                q.rec.status = "direct_ok"
                                q.rec.action = auto_direct and "direct" or "none"
                            else
                                q.rec.status = "unreachable"
                                q.rec.action = "none"
                            end
                        else
                            local d_ok = parsed.d_ok and true or false
                            local p_ok = parsed.p_ok and true or false
                            q.rec.direct_ok = d_ok
                            q.rec.proxy_ok = p_ok
                            if (not d_ok) and p_ok then
                                q.rec.status = "proxy_only"
                                q.rec.action = "proxy"
                                if prev_action ~= "proxy" then
                                    newly_proxied[#newly_proxied + 1] = q.key
                                    log(string.format("发现需代理漏网 IP: %s (直连不可达, 代理可达) -> 自动加入动态 IP 代理规则集", q.key))
                                end
                            elseif d_ok then
                                q.rec.status = "direct_ok"
                                q.rec.action = "none"
                            else
                                q.rec.status = "unreachable"
                                q.rec.action = "none"
                            end
                        end
                        if q.rec.action ~= prev_action then rules_changed = true end
                    end
                end
                idx = batch_end + 1
            end

            if proxy_cfg then os.remove(proxy_cfg) end
        end

        -- Avoid unnecessary flash writes when nothing changed; throttle pure hit-count flushes
        local data_exists = false
        do
            local df = io.open(DATA_FILE, "r")
            if df then data_exists = true; df:close() end
        end
        local need_save = (not data_exists) or dirty_struct or (captured_doms > 0) or (captured_ips > 0)
            or (probed_count > 0) or rules_changed
        if (not need_save) and hits_bumped and ((now_ts - (data.saved_ts or 0)) >= HIT_FLUSH_INTERVAL_SEC) then
            need_save = true
        end
        if need_save then
            save_records(data)
        end

        -- Sync dynamic providers whenever rules changed or files don't exist yet
        local sync_info = nil
        local f_check = io.open(RP_PROXY_DOM, "r")
        if f_check then f_check:close() end
        if rules_changed or reprobe_all or (not f_check) then
            sync_info = sync_dynamic_providers(data)
            if #newly_proxied > 0 then
                local closed = close_direct_conns_for(newly_proxied)
                log(string.format("已动态热加载 Mihomo 规则集：代理域名 %d 条 / 代理 IP %d 条 / 直连域名 %d 条%s",
                    sync_info.proxy_domains, sync_info.proxy_ips, sync_info.direct_domains,
                    closed > 0 and string.format("（已切断 %d 条旧直连）", closed) or ""))
            end
        end

        io.write(json.stringify({
            status = "ok",
            captured_domains = captured_doms,
            captured_ips = captured_ips,
            probed = probed_count,
            newly_proxied = newly_proxied,
            rules_changed = rules_changed,
            sync = sync_info
        }))
    end)

    release_lock()
    -- If more items were queued by watcher while we were probing, trigger one follow-up pass
    local qf = io.open(QUEUE_FILE, "r")
    if qf then
        local sz = qf:seek("end") or 0
        qf:close()
        if sz > 0 then
            os.execute("/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua scan --from-watcher >/dev/null 2>&1 &")
        end
    end
    if not ok then
        io.write(json.stringify({ status = "error", message = tostring(err) }))
    end
end

local function cmd_set_action(kind, key, act)
    if not acquire_lock(5) then
        io.write(json.stringify({ status = "busy", message = "后台漏网扫描正在运行，请稍后重试" }))
        return
    end
    local ok, err = pcall(function()
        local data = load_records()
        local tbl = (kind == "ip") and data.ips or data.domains
        local k = (kind == "ip") and key or tostring(key or ""):lower()
        if not tbl[k] then
            io.write(json.stringify({ status = "error", message = "记录不存在: " .. tostring(k) }))
            return
        end

        if act == "delete" then
            tbl[k] = nil
        elseif act == "proxy" then
            tbl[k].action = "proxy"
            tbl[k].status = "proxy_only"
            tbl[k].locked = true
        elseif act == "direct" then
            tbl[k].action = "direct"
            tbl[k].status = "direct_ok"
            tbl[k].locked = true
        elseif act == "ignore" then
            tbl[k].action = "none"
            tbl[k].status = "ignored"
            tbl[k].locked = true
        else
            io.write(json.stringify({ status = "error", message = "无效操作" }))
            return
        end

        save_records(data)
        local sync_info = sync_dynamic_providers(data)
        log(string.format("手动调整漏网记录 [%s] -> %s，已热重载 Mihomo 动态规则集", k, act))
        io.write(json.stringify({
            status = "ok",
            sync = sync_info,
            message = "已更新并零断网热加载 Mihomo 动态规则集！"
        }))
    end)
    release_lock()
    if not ok then
        io.write(json.stringify({ status = "error", message = tostring(err) }))
    end
end

local function cmd_probe_one(kind, key)
    if not acquire_lock(5) then
        io.write(json.stringify({ status = "busy", message = "后台漏网扫描正在运行，请稍后重试" }))
        return
    end
    local ok, err = pcall(function()
        local data = load_records()
        local tbl = (kind == "ip") and data.ips or data.domains
        local k = (kind == "ip") and key or tostring(key or ""):lower()
        local rec = tbl[k]
        if not rec then
            io.write(json.stringify({ status = "error", message = "记录不存在" }))
            return
        end

        local proxy_cfg = create_proxy_cfg()
        local now_str = os.date("%Y-%m-%d %H:%M:%S")
        local now_ts = os.time()
        local auto_direct = (uci:get(CONF, "config", "match_auto_direct") or "0") == "1"

        if kind == "ip" then
            local d_ok, p_ok = probe_ip(k, rec.ports, proxy_cfg)
            rec.direct_ok = d_ok
            rec.proxy_ok = p_ok
            rec.last_probe = now_str
            rec.last_probe_ts = now_ts
            rec.locked = false
            if (not d_ok) and p_ok then
                rec.status = "proxy_only"; rec.action = "proxy"
            elseif d_ok then
                rec.status = "direct_ok"; rec.action = "none"
            else
                rec.status = "unreachable"; rec.action = "none"
            end
        else
            local d_ok, p_ok, d_code, p_code, pub_ip = probe_domain(k, rec.ports, proxy_cfg)
            rec.direct_code = d_code
            rec.proxy_code = p_code
            rec.last_probe = now_str
            rec.last_probe_ts = now_ts
            rec.locked = false
            if pub_ip then rec.last_ip = pub_ip end
            if (not d_ok) and p_ok then
                rec.status = "proxy_only"; rec.action = "proxy"
            elseif d_ok then
                rec.status = "direct_ok"; rec.action = auto_direct and "direct" or "none"
            else
                rec.status = "unreachable"; rec.action = "none"
            end
        end
        if proxy_cfg then os.remove(proxy_cfg) end

        save_records(data)
        local sync_info = sync_dynamic_providers(data)
        io.write(json.stringify({
            status = "ok",
            record = rec,
            sync = sync_info,
            message = string.format("复测完成：%s → %s", k, rec.status)
        }))
    end)
    release_lock()
    if not ok then
        io.write(json.stringify({ status = "error", message = tostring(err) }))
    end
end

local function cmd_clear(scope)
    if not acquire_lock(5) then
        io.write(json.stringify({ status = "busy", message = "后台漏网扫描正在运行，请稍后重试" }))
        return
    end
    local ok, err = pcall(function()
        local data = load_records()
        if scope == "all" then
            data.domains = {}
            data.ips = {}
        elseif scope == "non_proxy" then
            for k, v in pairs(data.domains) do
                if v.action ~= "proxy" then data.domains[k] = nil end
            end
            for k, v in pairs(data.ips) do
                if v.action ~= "proxy" then data.ips[k] = nil end
            end
        end
        save_records(data)
        local sync_info = sync_dynamic_providers(data)
        io.write(json.stringify({ status = "ok", sync = sync_info, message = "记录已清理并同步刷新动态规则集" }))
    end)
    release_lock()
    if not ok then
        io.write(json.stringify({ status = "error", message = tostring(err) }))
    end
end

local function cmd_status()
    local data = load_records()
    local dom_list, ip_list = {}, {}
    local stats = {
        total_domains = 0, proxy_domains = 0, direct_domains = 0, pending_domains = 0,
        total_ips = 0, proxy_ips = 0, direct_ips = 0, pending_ips = 0
    }

    for k, v in pairs(data.domains) do
        stats.total_domains = stats.total_domains + 1
        if v.action == "proxy" then stats.proxy_domains = stats.proxy_domains + 1
        elseif v.status == "direct_ok" then stats.direct_domains = stats.direct_domains + 1
        elseif v.status == "pending" then stats.pending_domains = stats.pending_domains + 1 end
        dom_list[#dom_list + 1] = {
            key = k, hits = v.hits or 0, ports = v.ports or {}, last_ip = v.last_ip or "",
            last_seen = v.last_seen or "", last_probe = v.last_probe or "",
            direct_code = v.direct_code or 0, proxy_code = v.proxy_code or 0,
            status = v.status or "pending", action = v.action or "none", locked = v.locked and true or false
        }
    end
    for k, v in pairs(data.ips) do
        stats.total_ips = stats.total_ips + 1
        if v.action == "proxy" then stats.proxy_ips = stats.proxy_ips + 1
        elseif v.status == "direct_ok" then stats.direct_ips = stats.direct_ips + 1
        elseif v.status == "pending" then stats.pending_ips = stats.pending_ips + 1 end
        ip_list[#ip_list + 1] = {
            key = k, hits = v.hits or 0, ports = v.ports or {},
            last_seen = v.last_seen or "", last_probe = v.last_probe or "",
            direct_ok = v.direct_ok and true or false, proxy_ok = v.proxy_ok and true or false,
            status = v.status or "pending", action = v.action or "none", locked = v.locked and true or false
        }
    end

    local status_rank = { proxy_only = 4, pending = 3, direct_ok = 2, unreachable = 1, ignored = 0 }
    local function sort_fn(a, b)
        local ra, rb = status_rank[a.status] or 0, status_rank[b.status] or 0
        if ra ~= rb then return ra > rb end
        if a.hits ~= b.hits then return a.hits > b.hits end
        return a.key < b.key
    end
    table.sort(dom_list, sort_fn)
    table.sort(ip_list, sort_fn)

    -- Query Mihomo live provider registration & rule hit counts
    local prov = {
        proxy_active = false, proxy_count = 0, proxy_target = "",
        ip_active = false, ip_count = 0,
        direct_active = false, direct_count = 0,
        probe_listener = is_probe_listener_up(),
        watcher_running = (os.execute("pgrep -f mt_match_watcher.lua >/dev/null 2>&1") == 0),
        hits = {}
    }
    local pcode, praw = api_request("GET", "/providers/rules")
    if pcode == 200 then
        local pd = json.parse(praw)
        local pr = pd and pd.providers or {}
        if pr.mt_match_proxy then prov.proxy_active = true; prov.proxy_count = pr.mt_match_proxy.ruleCount or 0 end
        if pr.mt_match_proxy_ip then prov.ip_active = true; prov.ip_count = pr.mt_match_proxy_ip.ruleCount or 0 end
        if pr.mt_match_direct then prov.direct_active = true; prov.direct_count = pr.mt_match_direct.ruleCount or 0 end
    end
    local rcode, rraw = api_request("GET", "/rules")
    if rcode == 200 then
        local rd = json.parse(rraw)
        for _, r in ipairs(rd and rd.rules or {}) do
            local pl = tostring(r.payload or "")
            local rt = tostring(r.type or ""):lower()
            if pl == "mt_match_proxy" then
                prov.proxy_target = tostring(r.proxy or "")
            end
            if pl == "mt_match_proxy" or pl == "mt_match_proxy_ip" or pl == "mt_match_direct" or rt == "match" or rt == "final" then
                prov.hits[pl ~= "" and pl or "MATCH"] = (r.extra and r.extra.hitCount) or 0
            end
        end
    end

    io.write(json.stringify({
        status = "ok",
        updated_at = data.updated_at or "",
        stats = stats,
        providers = prov,
        domains = dom_list,
        ips = ip_list
    }))
end

local action = arg[1]
if action == "scan" then
    cmd_scan(arg)
elseif action == "sync" then
    local data = load_records()
    local proxy_servers = mt.load_proxy_server_domains(uci)
    local purged_cnt = purge_proxy_server_records(data, proxy_servers)
    if purged_cnt > 0 then
        save_records(data)
        log(string.format("已自动清理 %d 条误入漏网规则的订阅代理节点域名", purged_cnt))
    end
    local s = sync_dynamic_providers(data)
    io.write(json.stringify({ status = "ok", purged_proxy_nodes = purged_cnt, sync = s }))
elseif action == "set_action" then
    cmd_set_action(arg[2], arg[3], arg[4])
elseif action == "probe_one" then
    cmd_probe_one(arg[2], arg[3])
elseif action == "clear" then
    cmd_clear(arg[2] or "non_proxy")
elseif action == "status" then
    cmd_status()
elseif action == "_probe_item" then
    cmd_probe_item(arg[2], arg[3], arg[4], arg[5], arg[6])
else
    io.stderr:write("Usage: mt_match_guard.lua {scan [--reprobe-all]|sync|set_action <domain|ip> <key> <proxy|direct|ignore|delete>|probe_one <domain|ip> <key>|clear <all|non_proxy>|status}\n")
    os.exit(1)
end
