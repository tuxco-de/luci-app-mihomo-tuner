#!/usr/bin/lua

local json = require "luci.jsonc"
local uci = require "luci.model.uci".cursor()

local CONF = "mihomo_tuner"
local OC_RB = "/usr/share/mihomo_tuner/mt_openclash.rb"

local function shell_quote(s)
    return "'" .. tostring(s or ""):gsub("'", "'\\''") .. "'"
end

local function get_oc_api()
    local port = uci:get("openclash", "config", "cn_port") or "9090"
    if not tostring(port):match("^%d+$") then port = "9090" end
    local secret = uci:get("openclash", "config", "dashboard_password") or ""
    local auth = (secret ~= "") and ("-H " .. shell_quote("Authorization: Bearer " .. secret)) or ""
    return "http://127.0.0.1:" .. port, auth
end

local function api_request(method, path, body)
    local base, auth = get_oc_api()
    local cmd = "curl -s -m 4 -X " .. shell_quote(method) .. " " .. auth
    if body then
        cmd = cmd .. " -H 'Content-Type: application/json' -d " .. shell_quote(body)
    end
    cmd = cmd .. " -w '\\n__HTTP:%{http_code}' " .. shell_quote(base .. path) .. " 2>/dev/null"
    local p = io.popen(cmd)
    if not p then return 0, "" end
    local raw = p:read("*a") or ""
    p:close()
    local code = tonumber(raw:match("__HTTP:(%d+)%s*$")) or 0
    local resp = raw:gsub("\n?__HTTP:%d+%s*$", "")
    return code, resp
end

local function get_runtime_yaml()
    local p = io.popen("ps w 2>/dev/null | awk '/\\/clash / && /-f / {for(i=1;i<=NF;i++) if($i==\"-f\") {print $(i+1); exit}}'")
    if p then
        local out = (p:read("*a") or ""):gsub("%s+$", "")
        p:close()
        if out ~= "" then
            local f = io.open(out, "r")
            if f then f:close(); return out end
        end
    end
    local cfg = uci:get("openclash", "config", "config_path") or ""
    if cfg ~= "" then
        local base = cfg:match("([^/]+)$")
        if base then
            local rt = "/etc/openclash/" .. base
            local f = io.open(rt, "r")
            if f then f:close(); return rt end
        end
    end
    return nil
end

local function file_size_mb(path)
    local f = io.open(path, "rb")
    if not f then return nil end
    local sz = f:seek("end") or 0
    f:close()
    return string.format("%.1f MB", sz / (1024 * 1024))
end

local function split_csv(str)
    local set = {}
    if not str or str == "" then return set end
    for item in str:gmatch("[^,]+") do
        local v = item:gsub("^%s+", ""):gsub("%s+$", "")
        if v ~= "" then set[v] = true end
    end
    return set
end

local function split_csv_lower(str)
    local set = {}
    if not str or str == "" then return set end
    for item in str:gmatch("[^,]+") do
        local v = item:gsub("^%s+", ""):gsub("%s+$", ""):lower()
        if v ~= "" then set[v] = true end
    end
    return set
end

local function read_lines_list(path)
    local list = {}
    local f = io.open(path, "r")
    if not f then return list end
    for line in f:lines() do
        local s = line:gsub("^%s+", ""):gsub("%s+$", "")
        if s ~= "" and not s:match("^#") then
            list[#list + 1] = s
        end
    end
    f:close()
    return list
end

local function cmd_reload_config(yaml_path)
    if not yaml_path or yaml_path == "" then
        io.write(json.stringify({ status = "error", message = "missing yaml path" }))
        os.exit(1)
    end
    local body = json.stringify({ path = yaml_path })
    local code, resp = api_request("PUT", "/configs?force=true", body)
    api_request("POST", "/cache/dns/flush", "")
    local ok = (code >= 200 and code < 300)
    io.write(json.stringify({
        status = ok and "ok" or "error",
        http_code = code,
        response = resp
    }))
    if not ok then os.exit(1) end
end

local function cmd_flush_smart()
    local c1, r1 = api_request("POST", "/cache/smart/flush", "")
    if c1 < 200 or c1 >= 300 then
        c1, r1 = api_request("DELETE", "/cache/smart", "")
    end
    local c2 = api_request("POST", "/cache/dns/flush", "")
    local ok = (c1 >= 200 and c1 < 300) or (c2 >= 200 and c2 < 300)
    io.write(json.stringify({
        status = ok and "ok" or "error",
        smart_code = c1,
        dns_code = c2,
        response = r1
    }))
end

local function cmd_close_conns(args)
    local old_v4, old_v6, new_v4, new_v6 = "", "", "", ""
    local domains_set = {}
    local proxies_set = {}
    local force_all = false

    local i = 2
    while i <= #args do
        local a = args[i]
        if a == "--old-v4" then old_v4 = args[i + 1] or ""; i = i + 2
        elseif a == "--old-v6" then old_v6 = args[i + 1] or ""; i = i + 2
        elseif a == "--new-v4" then new_v4 = args[i + 1] or ""; i = i + 2
        elseif a == "--new-v6" then new_v6 = args[i + 1] or ""; i = i + 2
        elseif a == "--domains" then domains_set = split_csv_lower(args[i + 1] or ""); i = i + 2
        elseif a == "--proxies" then proxies_set = split_csv(args[i + 1] or ""); i = i + 2
        elseif a == "--force" then force_all = true; i = i + 1
        else i = i + 1 end
    end

    local code, raw = api_request("GET", "/connections")
    if code ~= 200 then
        io.write(json.stringify({ status = "error", closed = 0, message = "无法连接 OpenClash API" }))
        return
    end
    local data = json.parse(raw)
    if type(data) ~= "table" or type(data.connections) ~= "table" then
        io.write(json.stringify({ status = "ok", closed = 0, total = 0 }))
        return
    end

    local closed = 0
    local matched_targets = {}
    local total = #data.connections

    for _, c in ipairs(data.connections) do
        local id = c.id
        local meta = c.metadata or {}
        local host = (meta.host or ""):lower()
        local dst_ip = meta.destinationIP or ""
        local chains = c.chains or {}

        local should_close = false
        local reason_tag = nil

        -- 1. Connections using any accelerated CF proxy node in chains
        if next(proxies_set) ~= nil then
            for _, ch in ipairs(chains) do
                if proxies_set[ch] then
                    should_close = true
                    reason_tag = "节点:" .. ch
                    break
                end
            end
        end

        -- 2. Direct connections to CF proxy server domains or old optimal IP
        if not should_close and host ~= "" and domains_set[host] then
            local is_new_ip = (dst_ip ~= "" and (dst_ip == new_v4 or dst_ip == new_v6))
            if force_all or (not is_new_ip) then
                should_close = true
                reason_tag = host
            end
        end

        if not should_close and dst_ip ~= "" then
            if (old_v4 ~= "" and dst_ip == old_v4 and old_v4 ~= new_v4) or
               (old_v6 ~= "" and dst_ip == old_v6 and old_v6 ~= new_v6) then
                should_close = true
                reason_tag = (host ~= "" and host or dst_ip)
            end
        end

        if should_close and id and id ~= "" then
            local dc = api_request("DELETE", "/connections/" .. id)
            if dc >= 200 and dc < 300 then
                closed = closed + 1
                if reason_tag then matched_targets[reason_tag] = true end
            end
        end
    end

    local targets = {}
    for k in pairs(matched_targets) do targets[#targets + 1] = k end
    table.sort(targets)

    io.write(json.stringify({
        status = "ok",
        closed = closed,
        total = total,
        targets = targets
    }))
end

local function inspect_smart_yaml(yaml_path)
    local map = {}
    if not yaml_path then return map end
    local p = io.popen("ruby " .. shell_quote(OC_RB) .. " inspect_smart " .. shell_quote(yaml_path) .. " 2>/dev/null")
    if not p then return map end
    for line in p:lines() do
        local cols = {}
        for col in (line .. "\t"):gmatch("([^\t]*)\t") do
            cols[#cols + 1] = col
        end
        local name = cols[1]
        if name and name ~= "" then
            map[name] = {
                strategy = cols[2] or "",
                uselightgbm = cols[3] or "",
                collectdata = cols[4] or "",
                prefer_asn = cols[5] or "",
                tolerance = cols[6] or "",
                policy_priority = cols[7] or "",
                filter = cols[8] or ""
            }
        end
    end
    p:close()
    return map
end

local function inspect_groups_yaml(yaml_path, match_cfg_arg)
    local list = {}
    if not yaml_path then return list end
    local cmd = "ruby " .. shell_quote(OC_RB) .. " inspect_groups " .. shell_quote(yaml_path) .. " " .. shell_quote(match_cfg_arg or "") .. " 2>/dev/null"
    local p = io.popen(cmd)
    if not p then return list end
    for line in p:lines() do
        local cols = {}
        for col in (line .. "\t"):gmatch("([^\t]*)\t") do
            cols[#cols + 1] = col
        end
        local name = cols[1]
        if name and name ~= "" then
            list[#list + 1] = {
                name = name,
                type = cols[2] or "",
                disabled = (cols[3] == "1"),
                rule_count = tonumber(cols[4]) or 0,
                parent_count = tonumber(cols[5]) or 0,
                protected = (cols[6] == "1"),
                protect_reason = cols[7] or "",
                rules_preview = cols[8] or ""
            }
        end
    end
    p:close()
    return list
end

local function cmd_status()
    local oc_installed = (uci:get("openclash", "config", "enable") ~= nil) or (io.open("/etc/init.d/openclash", "r") ~= nil)
    local vcode, vraw = api_request("GET", "/version")
    local oc_running = (vcode == 200)
    local version_info = oc_running and (json.parse(vraw) or {}) or {}

    local match_proxy_active = false
    local match_proxy_count = 0
    if oc_running then
        local pcode, praw = api_request("GET", "/providers/rules")
        if pcode == 200 then
            local pdata = json.parse(praw)
            local rp = pdata and pdata.providers and pdata.providers.mt_match_proxy
            if rp then
                match_proxy_active = true
                match_proxy_count = rp.ruleCount or 0
            end
        end
    end

    local runtime_yaml = get_runtime_yaml()
    local yaml_smart = inspect_smart_yaml(runtime_yaml)
    local match_guard_en = uci:get(CONF, "config", "match_guard_enable") or "1"
    local match_target = uci:get(CONF, "config", "match_proxy_target") or ""
    local match_auto_dir = uci:get(CONF, "config", "match_auto_direct") or "0"
    local match_cfg_arg = tostring(match_guard_en) .. "|" .. tostring(match_target) .. "|" .. tostring(match_auto_dir)
    local groups_inventory = inspect_groups_yaml(runtime_yaml, match_cfg_arg)
    local live_group_map = {}
    local smart_groups = {}
    local all_groups = { "DIRECT", "REJECT" }
    local group_seen = { DIRECT = true, REJECT = true }

    if oc_running then
        local gcode, graw = api_request("GET", "/group")
        if gcode == 200 then
            local gdata = json.parse(graw)
            if gdata and type(gdata.proxies) == "table" then
                for _, g in ipairs(gdata.proxies) do
                    local gname = g.name or ""
                    if gname ~= "" then
                        live_group_map[gname] = {
                            now = g.now or "",
                            alive = g.alive and true or false,
                            all_count = type(g.all) == "table" and #g.all or 0
                        }
                    end
                    if gname ~= "" and not group_seen[gname] then
                        group_seen[gname] = true
                        all_groups[#all_groups + 1] = gname
                    end
                    if g.type == "Smart" then
                        local ys = yaml_smart[gname] or {}
                        smart_groups[#smart_groups + 1] = {
                            name = gname,
                            now = g.now or "",
                            alive = g.alive and true or false,
                            all_count = type(g.all) == "table" and #g.all or 0,
                            strategy = ys.strategy or "",
                            uselightgbm = ys.uselightgbm or "",
                            collectdata = ys.collectdata or "",
                            prefer_asn = ys.prefer_asn or "",
                            tolerance = ys.tolerance or "",
                            policy_priority = ys.policy_priority or "",
                            filter = ys.filter or ""
                        }
                    end
                end
            end
        end
    end

    local disabled_groups_count = 0
    local shelved_rules_count = 0
    for _, gi in ipairs(groups_inventory) do
        local lg = live_group_map[gi.name]
        if lg then
            gi.now = lg.now
            gi.alive = lg.alive
            gi.all_count = lg.all_count
        else
            gi.now = ""
            gi.alive = false
            gi.all_count = 0
        end
        if gi.disabled then
            disabled_groups_count = disabled_groups_count + 1
            shelved_rules_count = shelved_rules_count + (gi.rule_count or 0)
        end
    end

    -- Fetch live rule hit counts for MATCH guard
    local rule_hits = {}
    if oc_running then
        local rcode, rraw = api_request("GET", "/rules")
        if rcode == 200 then
            local rdata = json.parse(rraw)
            if rdata and type(rdata.rules) == "table" then
                local interesting = { ["mt_match_proxy"] = true, ["mt_match_proxy_ip"] = true }
                for _, r in ipairs(rdata.rules) do
                    local pl = tostring(r.payload or "")
                    if interesting[pl:lower()] then
                        local key = string.upper(tostring(r.type or "")) .. "|" .. pl:lower() .. "|" .. tostring(r.proxy or "")
                        local ex = r.extra or {}
                        rule_hits[key] = {
                            hit_count = ex.hitCount or 0,
                            miss_count = ex.missCount or 0,
                            disabled = ex.disabled and true or false,
                            index = r.index or 0
                        }
                        if pl == "mt_match_proxy" then
                            rule_hits["mt_match_proxy"] = rule_hits[key]
                        end
                    end
                end
            end
        end
    end

    -- Load discovered CF proxy nodes cache
    local proxy_nodes = {}
    for _, line in ipairs(read_lines_list("/tmp/mt_oc_proxy_nodes")) do
        local name, srv, ptype = line:match("^([^|]+)|([^|]+)|?(.*)$")
        if name and srv then
            proxy_nodes[#proxy_nodes + 1] = { name = name, server = srv, type = ptype or "" }
        end
    end

    local total_conns = 0
    if oc_running then
        local ccode, craw = api_request("GET", "/connections")
        if ccode == 200 then
            local cdata = json.parse(craw)
            if cdata and type(cdata.connections) == "table" then
                total_conns = #cdata.connections
            end
        end
    end

    local model_mb = file_size_mb("/etc/openclash/Model.bin")
    local weight_mb = file_size_mb("/etc/openclash/smart_weight_data.csv")

    io.write(json.stringify({
        installed = oc_installed,
        running = oc_running,
        version = version_info.version or "",
        meta = version_info.meta or false,
        en_mode = uci:get("openclash", "config", "en_mode") or "",
        oc_enable = uci:get(CONF, "config", "oc_enable") or "1",
        oc_sync_hosts = uci:get(CONF, "config", "oc_sync_hosts") or "1",
        oc_close_conns = uci:get(CONF, "config", "oc_close_conns") or "1",
        smart_enable = uci:get(CONF, "config", "smart_enable") or "0",
        match_guard_enable = uci:get(CONF, "config", "match_guard_enable") or "1",
        lgbm_model = {
            exists = (model_mb ~= nil),
            size = model_mb or "",
            weight_csv_size = weight_mb or ""
        },
        smart_groups = smart_groups,
        all_groups = all_groups,
        groups_inventory = groups_inventory,
        disabled_groups_count = disabled_groups_count,
        shelved_rules_count = shelved_rules_count,
        match_proxy_active = match_proxy_active,
        match_proxy_count = match_proxy_count,
        rule_hits = rule_hits,
        proxy_nodes = proxy_nodes,
        total_connections = total_conns
    }))
end

local action = arg[1]
if action == "reload_config" then
    cmd_reload_config(arg[2])
elseif action == "flush_smart" then
    cmd_flush_smart()
elseif action == "close_conns" then
    cmd_close_conns(arg)
elseif action == "status" then
    cmd_status()
else
    io.stderr:write("Usage: mt_openclash.lua {reload_config <yaml>|flush_smart|close_conns [...]|status}\n")
    os.exit(1)
end
