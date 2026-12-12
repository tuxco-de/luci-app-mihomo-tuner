local json = require "luci.jsonc"

local function get_policy_groups()
    local groups = {}
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_openclash.lua status 2>/dev/null")
    if p then
        local raw = p:read("*a") or ""
        p:close()
        local data = json.parse(raw)
        if type(data) == "table" and type(data.all_groups) == "table" and #data.all_groups > 0 then
            for _, g in ipairs(data.all_groups) do
                if g ~= "DIRECT" and g ~= "REJECT" then
                    groups[#groups + 1] = g
                end
            end
        end
    end
    return groups
end

local m, s, o

m = Map("mihomo_tuner", translate("Mihomo 优化 — MATCH 漏网流量优化"),
    translate("自动监控并记录经过 Mihomo <code>MATCH</code> 兜底规则的域名与公网 IP，自动发起<b>非代理直连</b>与<b>指定代理出口</b>双链路连通性探测（通过独立回环探针兼容黑名单 <code>MATCH,DIRECT</code> 订阅）：将<b>非代理不可访问、但代理可访问</b>的域名和 IP 写入动态规则集（<code>mt_match_proxy.yaml</code> / <code>mt_match_proxy_ip.yaml</code>），并通过 <code>PUT /providers/rules/...</code> 让 Mihomo <b>零断网原地热加载</b>。"))

-- 分组 1：实时漏网记录与动态规则监控面板（前置，打开页面即看状态）
s = m:section(TypedSection, "mihomo_tuner", translate("漏网流量实时监控与动态规则管理"))
s.anonymous = true
s.addremove = false

o = s:option(DummyValue, "_match_view")
o.rawhtml = true
o.template = "mihomo_tuner/match_guard"

-- 分组 2：巡检与动态规则策略配置（双列网格）
s = m:section(TypedSection, "mihomo_tuner", translate("漏网流量巡检与动态规则策略"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "match_guard_enable", translate("启用 MATCH 漏网流量自动优化"), translate("开启后通过 Mihomo 实时日志流毫秒级捕获漏网短连接（如被 SNI 重置的域名）并辅以定时巡检，自动双链路探测并热更新动态规则集"))
o.rmempty = false
o.default = "1"

o = s:option(ListValue, "match_guard_period", translate("后台巡检频率"), translate("无新漏网域名时仅做极轻量 API 扫描（耗时 < 30ms），发现新条目才自动探测"))
o:depends("match_guard_enable", "1")
o:value("1m", translate("每 1 分钟（极速捕获）"))
o:value("2m", translate("每 2 分钟（推荐默认）"))
o:value("5m", translate("每 5 分钟"))
o:value("10m", translate("每 10 分钟"))
o:value("15m", translate("每 15 分钟"))
o.default = "2m"

o = s:option(Value, "match_proxy_target", translate("动态代理规则目标策略组"), translate("留空则自动识别当前订阅的主代理策略组（更换订阅后自动适配不报错）；规则挂载在 MATCH 之前"))
o:depends("match_guard_enable", "1")
o:value("", translate("自动识别主代理策略组（推荐）"))
for _, g in ipairs(get_policy_groups()) do
    o:value(g, g)
end
o.default = ""

o = s:option(Flag, "match_probe_ip", translate("同时探测漏网纯 IP 流量"), translate("对无域名的纯 IP 漏网连接（如直连公网 IP / 非 HTTP 端口）同样进行直连与代理隧道探测"))
o:depends("match_guard_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(Flag, "match_auto_direct", translate("自动将直连可达漏网域名加入动态直连规则集"), translate("可选：将实测非代理直连可访问的漏网域名自动写入 mt_match_direct.yaml 走 DIRECT，避免继续落入漏网兜底消耗代理流量"))
o:depends("match_guard_enable", "1")
o.rmempty = false
o.default = "0"

function m.on_after_commit(self)
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh cron >/dev/null 2>&1")
    luci.sys.call("/etc/init.d/mihomo_tuner reload >/dev/null 2>&1 &")
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1 &")
end

return m
