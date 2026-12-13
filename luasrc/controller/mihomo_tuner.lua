module("luci.controller.mihomo_tuner", package.seeall)

local sys = require "luci.sys"
local json = require "luci.jsonc"

local function shell_quote(s)
    return "'" .. tostring(s or ""):gsub("'", "'\\''") .. "'"
end

local function require_post()
    local method = (luci.http.getenv("REQUEST_METHOD") or ""):upper()
    if method ~= "POST" then
        luci.http.status(405, "Method Not Allowed")
        luci.http.prepare_content("application/json")
        luci.http.write_json({ status = "error", message = "仅允许 POST 请求" })
        return false
    end
    local expected = luci.dispatcher and luci.dispatcher.context and luci.dispatcher.context.authtoken
    if type(expected) == "string" and expected ~= "" then
        local got = luci.http.formvalue("token") or luci.http.getenv("HTTP_X_CSRF_TOKEN") or ""
        if got ~= expected then
            luci.http.status(403, "Forbidden")
            luci.http.prepare_content("application/json")
            luci.http.write_json({ status = "error", message = "安全校验失败（无效 CSRF Token），请刷新页面后重试" })
            return false
        end
    end
    return true
end

local function is_valid_ip(ip)
    if type(ip) ~= "string" or ip == "" then return false end
    return ip:match("^[0-9a-fA-F%.:]+$") ~= nil
end

local function read_state_file()
    local state = { phase = "idle", detail = "", updated = "" }
    local f = io.open("/tmp/mihomo_tuner_state", "r")
    if f then
        for line in f:lines() do
            local k, v = line:match("^([%w_]+)=(.*)$")
            if k and v then
                state[k] = v
            end
        end
        f:close()
    end
    return state
end

local function parse_csv_candidates(path, limit)
    local list = {}
    local f = io.open(path, "r")
    if not f then return list end
    local idx = 0
    for line in f:lines() do
        idx = idx + 1
        if idx > 1 then
            local clean_line = line:gsub("\r", "")
            local cols = {}
            for col in (clean_line .. ","):gmatch("([^,]*),") do
                cols[#cols + 1] = col:gsub("^%s+", ""):gsub("%s+$", "")
            end
            if cols[1] and cols[1] ~= "" then
                list[#list + 1] = {
                    ip = cols[1],
                    sent = cols[2] or "",
                    recv = cols[3] or "",
                    loss = cols[4] or "0.00",
                    latency = cols[5] or "",
                    speed = cols[6] or "",
                    colo = cols[7] or ""
                }
                if limit and #list >= limit then
                    break
                end
            end
        end
    end
    f:close()
    return list
end

local function read_cf_proxy_nodes()
    local nodes = {}
    local f = io.open("/tmp/mt_oc_proxy_nodes", "r")
    if not f then return nodes end
    for line in f:lines() do
        local clean = line:gsub("^%s+", ""):gsub("%s+$", "")
        local name, srv, ptype = clean:match("^([^|]+)|([^|]+)|?(.*)$")
        if name and srv then
            nodes[#nodes + 1] = { name = name, server = srv, type = ptype or "" }
        end
    end
    f:close()
    return nodes
end

local function is_speedtest_running()
    return (sys.call("pgrep -f 'mihomo_tuner.sh run|/usr/bin/cfst' >/dev/null 2>&1") == 0)
end

function index()
    if not nixio.fs.access("/etc/config/mihomo_tuner") then
        return
    end

    entry({"admin", "services", "mihomo_tuner"}, alias("admin", "services", "mihomo_tuner", "clash"), _("Mihomo 优化"), 65).dependent = true
    entry({"admin", "services", "mihomo_tuner", "clash"}, cbi("mihomo_tuner_clash"), _("Smart 策略与联动"), 10).leaf = true
    entry({"admin", "services", "mihomo_tuner", "match"}, cbi("mihomo_tuner_match"), _("漏网流量优化"), 20).leaf = true
    entry({"admin", "services", "mihomo_tuner", "cf"}, cbi("mihomo_tuner_cf"), _("CF 节点优选"), 30).leaf = true

    -- CF Proxy Node SpeedTest APIs
    entry({"admin", "services", "mihomo_tuner", "run_now"}, call("action_run_now")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "stop_now"}, call("action_stop_now")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "discover_nodes"}, call("action_discover_nodes")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "pin_ip"}, call("action_pin_ip")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "get_log"}, call("action_get_log")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "clear_log"}, call("action_clear_log")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "status"}, call("action_status")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "reload_dns"}, call("action_reload_dns")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "query_dns"}, call("action_query_dns")).leaf = true

    -- Mihomo Enhancement APIs
    entry({"admin", "services", "mihomo_tuner", "oc_status"}, call("action_oc_status")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "oc_sync"}, call("action_oc_sync")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "oc_close_conns"}, call("action_oc_close_conns")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "oc_flush_smart"}, call("action_oc_flush_smart")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "oc_toggle_group"}, call("action_oc_toggle_group")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "oc_restore_all_groups"}, call("action_oc_restore_all_groups")).leaf = true

    -- MATCH Guard APIs
    entry({"admin", "services", "mihomo_tuner", "match_status"}, call("action_match_status")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "match_scan"}, call("action_match_scan")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "match_action"}, call("action_match_action")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "match_probe"}, call("action_match_probe")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "match_clear"}, call("action_match_clear")).leaf = true

    -- Smart Weight CSV Denoise & Rotation APIs
    entry({"admin", "services", "mihomo_tuner", "csv_inspect"}, call("action_csv_inspect")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "csv_maintain"}, call("action_csv_maintain")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "csv_reset"}, call("action_csv_reset")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "csv_clear_archives"}, call("action_csv_clear_archives")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "csv_export"}, call("action_csv_export")).leaf = true

    -- LightGBM Model.bin Management APIs
    entry({"admin", "services", "mihomo_tuner", "model_inspect"}, call("action_model_inspect")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "model_install_url"}, call("action_model_install_url")).leaf = true
    entry({"admin", "services", "mihomo_tuner", "model_restore"}, call("action_model_restore")).leaf = true
end

function action_run_now()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local running = is_speedtest_running()
    if not running then
        sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh run >/dev/null 2>&1 &")
    end
    luci.http.write_json({ status = "running", running = true })
end

function action_stop_now()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh stop >/dev/null 2>&1")
    luci.http.write_json({ status = "stopped", running = false })
end

function action_discover_nodes()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    if is_speedtest_running() then
        luci.http.write_json({ status = "busy", message = "当前有测速任务正在运行，请稍后再试" })
        return
    end
    local res = sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh discover_nodes >/dev/null 2>&1")
    local nodes = read_cf_proxy_nodes()
    luci.http.write_json({
        status = (res == 0) and "ok" or "error",
        nodes = nodes,
        message = (res == 0)
            and ("扫描完成：在 OpenClash 中识别到 " .. #nodes .. " 个 Cloudflare 代理节点并已同步生效")
            or "扫描失败，请查看日志"
    })
end

function action_pin_ip()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local family = luci.http.formvalue("family") or "v4"
    local ip = luci.http.formvalue("ip") or ""
    local colo = (luci.http.formvalue("colo") or ""):gsub("[^%w%-/]", "")
    local lat = (luci.http.formvalue("latency") or ""):gsub("[^%d%.%s%w]", "")
    local spd = (luci.http.formvalue("speed") or ""):gsub("[^%d%.%s%w/]", "")

    if family ~= "v4" and family ~= "v6" then
        family = ip:find(":") and "v6" or "v4"
    end
    if not is_valid_ip(ip) then
        luci.http.write_json({ status = "error", message = "无效的 IP 地址" })
        return
    end

    local cmd = string.format(
        "/usr/share/mihomo_tuner/mihomo_tuner.sh pin %s %s %s %s %s 2>/dev/null",
        shell_quote(family), shell_quote(ip), shell_quote(colo), shell_quote(lat), shell_quote(spd)
    )
    local p = io.popen(cmd .. "; echo __RC:$?")
    local out = p and p:read("*a") or ""
    if p then p:close() end
    local rc = tonumber(out:match("__RC:(%d+)")) or 1
    local msg = out:gsub("__RC:%d+%s*$", ""):gsub("^%s+", ""):gsub("%s+$", "")
    local first_line = msg:match("^([^\r\n]+)") or ""

    luci.http.write_json({
        status = (rc == 0) and "ok" or "error",
        message = (rc == 0)
            and ("已切换最优 " .. family:upper() .. " 节点为 " .. ip .. " 并同步 OpenClash")
            or (first_line ~= "" and first_line or "切换节点失败")
    })
end

function action_get_log()
    local req_sig = luci.http.formvalue("sig") or ""
    local st = nixio.fs.stat("/var/log/mihomo_tuner.log")
    local cur_sig = st and (tostring(st.mtime or 0) .. ":" .. tostring(st.size or 0)) or "empty"
    if req_sig ~= "" and req_sig == cur_sig then
        luci.http.status(204, "No Content")
        luci.http.header("X-MT-Log-Sig", cur_sig)
        luci.http.prepare_content("text/plain; charset=utf-8")
        return
    end
    luci.http.header("X-MT-Log-Sig", cur_sig)
    luci.http.prepare_content("text/plain; charset=utf-8")
    local f = io.open("/var/log/mihomo_tuner.log", "r")
    if f then
        local content = f:read("*a")
        f:close()
        luci.http.write((content and content ~= "") and content or "暂无运行日志")
    else
        luci.http.write("暂无运行日志")
    end
end

function action_clear_log()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local f = io.open("/var/log/mihomo_tuner.log", "w")
    if f then
        f:write("")
        f:close()
    end
    luci.http.write_json({ status = "cleared" })
end

function action_status()
    luci.http.prepare_content("application/json")
    local u = require "luci.model.uci".cursor()
    local running = is_speedtest_running()
    local state = running and read_state_file() or { phase = "idle", detail = "", updated = "" }

    luci.http.write_json({
        running = running,
        phase = state.phase,
        phase_detail = state.detail,
        enabled = u:get("mihomo_tuner", "config", "enabled") or "0",
        opt_mode = u:get("mihomo_tuner", "config", "opt_mode") or "speed",
        test_ipv6 = u:get("mihomo_tuner", "config", "test_ipv6") or "0",
        cron_enable = u:get("mihomo_tuner", "config", "cron_enable") or "0",
        cron_period = u:get("mihomo_tuner", "config", "cron_period") or "2h",
        optimal_ip = u:get("mihomo_tuner", "config", "optimal_ip") or "",
        optimal_colo = u:get("mihomo_tuner", "config", "optimal_colo") or "",
        optimal_latency = u:get("mihomo_tuner", "config", "optimal_latency") or "",
        optimal_speed = u:get("mihomo_tuner", "config", "optimal_speed") or "",
        optimal_ipv6 = u:get("mihomo_tuner", "config", "optimal_ipv6") or "",
        optimal_ipv6_colo = u:get("mihomo_tuner", "config", "optimal_ipv6_colo") or "",
        optimal_ipv6_latency = u:get("mihomo_tuner", "config", "optimal_ipv6_latency") or "",
        optimal_ipv6_speed = u:get("mihomo_tuner", "config", "optimal_ipv6_speed") or "",
        last_run = u:get("mihomo_tuner", "config", "last_run") or "未运行",
        proxy_nodes = read_cf_proxy_nodes(),
        candidates_v4 = parse_csv_candidates("/tmp/cfst_res_v4.csv", 15),
        candidates_v6 = parse_csv_candidates("/tmp/cfst_res_v6.csv", 15)
    })
end

function action_reload_dns()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local res = sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh apply >/dev/null 2>&1")
    luci.http.write_json({
        status = (res == 0) and "ok" or "error",
        message = (res == 0) and "已刷新 Clash CF 代理节点解析并热重载！" or "重载失败"
    })
end

function action_query_dns()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local domain = luci.http.formvalue("domain") or ""
    domain = domain:lower():gsub("^%s+", ""):gsub("%s+$", ""):gsub("^https?://", ""):gsub("/.*$", ""):gsub(":%d+$", "")
    domain = domain:gsub("[^%w%.-]", "")
    if domain == "" or not domain:find("%.") then
        luci.http.write_json({ status = "error", message = "域名无效" })
        return
    end

    local p = io.popen("nslookup " .. shell_quote(domain) .. " 127.0.0.1 2>/dev/null")
    local out = p and p:read("*a") or ""
    if p then p:close() end

    local ips = {}
    local seen = {}
    local in_ans = false
    for line in out:gmatch("[^\r\n]+") do
        if line:match("^Name:") then
            in_ans = true
        elseif in_ans then
            local ip = line:match("^Address%s*%d*:%s*([%x%.:]+)")
            if ip then
                ip = ip:gsub("#.*$", "")
                if ip:match("^%d+%.%d+%.%d+%.%d+:%d+$") then
                    ip = ip:gsub(":%d+$", "")
                end
                if ip ~= "" and ip ~= "127.0.0.1" and not seen[ip] then
                    seen[ip] = true
                    table.insert(ips, ip)
                end
            end
        end
    end

    luci.http.write_json({
        status = "ok",
        domain = domain,
        ips = ips,
        raw = out
    })
end

function action_oc_status()
    luci.http.prepare_content("application/json")
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_openclash.lua status 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ installed = false, running = false })
    end
end

function action_oc_sync()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local res = sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1")
    luci.http.write_json({
        status = (res == 0) and "ok" or "error",
        message = (res == 0) and "已同步 CF 代理节点 hosts、Smart 策略与规则至 OpenClash 并热重载！" or "OpenClash 同步失败，请查看运行日志"
    })
end

function action_oc_close_conns()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local p = io.popen("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_close_conns 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local jstr = raw:match("({.*})$") or raw
    local parsed = json.parse(jstr)
    if type(parsed) == "table" and parsed.status == "ok" then
        local closed = parsed.closed or 0
        luci.http.write_json({
            status = "ok",
            closed = closed,
            targets = parsed.targets or {},
            message = (closed > 0)
                and ("已精准断开 " .. closed .. " 条 CF 代理节点的旧长连接！")
                or "当前没有需要断开的旧连接"
        })
    else
        luci.http.write_json({
            status = "error",
            closed = 0,
            message = "连接 OpenClash API 失败"
        })
    end
end

function action_oc_flush_smart()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_openclash.lua flush_smart 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" and parsed.status == "ok" then
        luci.http.write_json({
            status = "ok",
            message = "已刷新 Mihomo Smart 权重缓存与 DNS 缓存！"
        })
    else
        luci.http.write_json({
            status = "error",
            message = "刷新 Smart 缓存失败，请确认 OpenClash 正在运行"
        })
    end
end

function action_oc_toggle_group()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local group = (luci.http.formvalue("group") or ""):gsub("[\r\n\t]", ""):gsub("^%s+", ""):gsub("%s+$", "")
    local disable_req = (luci.http.formvalue("disabled") == "1")
    if group == "" then
        luci.http.write_json({ status = "error", message = "无效的策略组名称" })
        return
    end

    -- Pre-check protection & rule count before mutating UCI
    local rule_cnt = 0
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_openclash.lua status 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local st = json.parse(raw)
    if type(st) == "table" and type(st.groups_inventory) == "table" then
        for _, gi in ipairs(st.groups_inventory) do
            if gi.name == group then
                rule_cnt = gi.rule_count or 0
                if disable_req and gi.protected then
                    luci.http.write_json({
                        status = "error",
                        message = "策略组「" .. group .. "」受保护（" .. (gi.protect_reason or "核心依赖") .. "），不可停用"
                    })
                    return
                end
                break
            end
        end
    end

    local u = require "luci.model.uci".cursor()
    local oc_en = u:get("mihomo_tuner", "config", "oc_enable") or "1"
    if disable_req and oc_en ~= "1" then
        luci.http.write_json({ status = "error", message = "请先开启「启用 Mihomo 深度增强」开关" })
        return
    end

    local cur = u:get_list("mihomo_tuner", "config", "disabled_groups")
    if type(cur) ~= "table" then cur = {} end
    local next_list = {}
    local seen = {}
    for _, item in ipairs(cur) do
        local s = tostring(item or "")
        if s ~= "" and s ~= group and not seen[s] then
            seen[s] = true
            next_list[#next_list + 1] = s
        end
    end
    if disable_req then
        next_list[#next_list + 1] = group
    end

    if #next_list > 0 then
        u:set_list("mihomo_tuner", "config", "disabled_groups", next_list)
    else
        u:delete("mihomo_tuner", "config", "disabled_groups")
    end
    u:commit("mihomo_tuner")

    local rc = sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1")
    if rc ~= 0 then
        -- Rollback UCI list on patch failure
        if #cur > 0 then
            u:set_list("mihomo_tuner", "config", "disabled_groups", cur)
        else
            u:delete("mihomo_tuner", "config", "disabled_groups")
        end
        u:commit("mihomo_tuner")
        luci.http.write_json({ status = "error", message = "热修补 Mihomo 配置失败，已自动回滚" })
        return
    end

    local msg
    if disable_req then
        msg = "已临时停用「" .. group .. "」并跳过 " .. rule_cnt .. " 条对应规则，Mihomo 已无感热重载！"
    else
        msg = "已恢复「" .. group .. "」及其 " .. rule_cnt .. " 条规则，Mihomo 已无感热重载！"
    end
    luci.http.write_json({
        status = "ok",
        group = group,
        disabled = disable_req,
        rule_count = rule_cnt,
        message = msg
    })
end

function action_oc_restore_all_groups()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local u = require "luci.model.uci".cursor()
    u:delete("mihomo_tuner", "config", "disabled_groups")
    u:commit("mihomo_tuner")
    local rc = sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1")
    luci.http.write_json({
        status = (rc == 0) and "ok" or "error",
        message = (rc == 0) and "已恢复全部已停用的策略组及对应规则，Mihomo 已无感热重载！" or "恢复失败，请查看日志"
    })
end

function action_match_status()
    luci.http.prepare_content("application/json")
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua status 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", domains = {}, ips = {}, stats = {}, providers = {} })
    end
end

function action_match_scan()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local reprobe = (luci.http.formvalue("reprobe") == "1") and " --reprobe-all" or ""
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua scan" .. reprobe .. " 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", message = "扫描执行失败，请查看日志" })
    end
end

function action_match_action()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local kind = (luci.http.formvalue("kind") == "ip") and "ip" or "domain"
    local key = (luci.http.formvalue("key") or ""):gsub("[^%w%.:%-]", "")
    local act = luci.http.formvalue("act") or ""
    if key == "" or (act ~= "proxy" and act ~= "direct" and act ~= "ignore" and act ~= "delete") then
        luci.http.write_json({ status = "error", message = "参数无效" })
        return
    end
    local cmd = string.format(
        "/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua set_action %s %s %s 2>/dev/null",
        shell_quote(kind), shell_quote(key), shell_quote(act)
    )
    local p = io.popen(cmd)
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", message = "操作失败" })
    end
end

function action_match_probe()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local kind = (luci.http.formvalue("kind") == "ip") and "ip" or "domain"
    local key = (luci.http.formvalue("key") or ""):gsub("[^%w%.:%-]", "")
    if key == "" then
        luci.http.write_json({ status = "error", message = "无效条目" })
        return
    end
    local cmd = string.format(
        "/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua probe_one %s %s 2>/dev/null",
        shell_quote(kind), shell_quote(key)
    )
    local p = io.popen(cmd)
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", message = "复测失败" })
    end
end

function action_match_clear()
    if not require_post() then return end
    luci.http.prepare_content("application/json")
    local scope = (luci.http.formvalue("scope") == "all") and "all" or "non_proxy"
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua clear " .. shell_quote(scope) .. " 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", message = "清理失败" })
    end
end

local function run_csv_cmd(subcmd)
    luci.http.prepare_content("application/json")
    local p = io.popen("/bin/sh /usr/share/mihomo_tuner/mt_smart_csv.sh " .. subcmd .. " 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", message = "Smart 权重数据处理失败" })
    end
end

function action_csv_inspect()
    run_csv_cmd("inspect")
end

function action_csv_maintain()
    if not require_post() then return end
    run_csv_cmd("maintain --force")
end

function action_csv_reset()
    if not require_post() then return end
    run_csv_cmd("reset")
end

function action_csv_clear_archives()
    if not require_post() then return end
    run_csv_cmd("clear_archives")
end

function action_csv_export()
    local target = nil
    local fname = "smart_weight_data.csv"
    local ctype = "text/csv; charset=utf-8"

    -- Prefer newest cleaned gzip archive if available, else active smart_weight_data.csv
    local p = io.popen("ls -1t /etc/mihomo_tuner/smart_archives/smart_weight_*.csv.gz 2>/dev/null | head -n 1")
    if p then
        local arch = (p:read("*a") or ""):gsub("%s+$", "")
        p:close()
        if arch ~= "" then
            target = arch
            fname = arch:match("([^/]+)$") or "smart_weight_clean.csv.gz"
            ctype = "application/gzip"
        end
    end

    if not target then
        local fcheck = io.open("/etc/openclash/smart_weight_data.csv", "rb")
        if fcheck then
            fcheck:close()
            target = "/etc/openclash/smart_weight_data.csv"
        end
    end

    if not target then
        luci.http.status(404, "Not Found")
        luci.http.prepare_content("text/plain; charset=utf-8")
        luci.http.write("未找到可导出的 Smart 权重数据文件")
        return
    end

    luci.http.header("Content-Disposition", 'attachment; filename="' .. fname .. '"')
    luci.http.prepare_content(ctype)
    local f = io.open(target, "rb")
    if f then
        while true do
            local chunk = f:read(65536)
            if not chunk then break end
            luci.http.write(chunk)
        end
        f:close()
    end
end

local function run_model_cmd(cmd_args)
    luci.http.prepare_content("application/json")
    local p = io.popen("/bin/sh /usr/share/mihomo_tuner/mt_model_mgr.sh " .. cmd_args .. " 2>/dev/null")
    local raw = p and p:read("*a") or ""
    if p then p:close() end
    local parsed = json.parse(raw)
    if type(parsed) == "table" then
        luci.http.write_json(parsed)
    else
        luci.http.write_json({ status = "error", message = "LightGBM 模型操作失败" })
    end
end

function action_model_inspect()
    run_model_cmd("inspect")
end

function action_model_install_url()
    if not require_post() then return end
    local url = (luci.http.formvalue("url") or ""):gsub("^%s+", ""):gsub("%s+$", "")
    if not url:match("^https?://[%w%._/:%?&#=%%+%-]+$") then
        luci.http.prepare_content("application/json")
        luci.http.write_json({ status = "error", message = "请输入合法的 http:// 或 https:// Model.bin 下载地址" })
        return
    end
    run_model_cmd("install_url " .. shell_quote(url))
end

function action_model_restore()
    if not require_post() then return end
    local backup = (luci.http.formvalue("backup") or ""):gsub("[^%w%._%-]", "")
    if backup ~= "" then
        run_model_cmd("restore " .. shell_quote(backup))
    else
        run_model_cmd("restore")
    end
end
