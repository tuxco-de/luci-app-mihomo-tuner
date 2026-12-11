local json = require "luci.jsonc"

local function get_policy_groups()
    local groups = { "DIRECT", "REJECT" }
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_openclash.lua status 2>/dev/null")
    if p then
        local raw = p:read("*a") or ""
        p:close()
        local data = json.parse(raw)
        if type(data) == "table" and type(data.all_groups) == "table" and #data.all_groups > 0 then
            return data.all_groups
        end
    end
    return groups
end

local m, s, o

m = Map("mihomo_tuner", translate("Mihomo 优化 — 自动化路由规则引擎"),
    translate("在此集中管理置顶优先级的自定义分流规则，保存后自动注入 Mihomo 运行时配置并零断网热重载（同时通过覆写钩子持久化，OpenClash 重启不丢失）。支持直接从当前实时活跃连接一键生成分流规则。"))

s = m:section(TypedSection, "mihomo_tuner", translate("自动化规则总控与快捷建规则"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "auto_rules_enable", translate("启用自动化规则注入"), translate("开启后将下方启用的自定义规则置顶注入 Mihomo 规则表（位于私有/局域网规则之后、通用分流规则之前）；切换订阅若目标策略组不存在将自动跳过，避免重载报错"))
o.rmempty = false
o.default = "1"

o = s:option(DummyValue, "_rules_panel", translate("快捷操作与实时流量"))
o.rawhtml = true
o.template = "mihomo_tuner/rules_panel"

s = m:section(TypedSection, "auto_rule", translate("自定义置顶分流规则列表"),
    translate("规则按表格自上而下顺序置顶生效，优先级高于通用 <code>geosite / geolocation-!cn</code> 分流规则。"))
s.template = "cbi/tblsection"
s.anonymous = true
s.addremove = true

o = s:option(Flag, "enabled", translate("启用"))
o.rmempty = false
o.default = "1"

o = s:option(ListValue, "rule_type", translate("匹配类型"))
o:value("DOMAIN-SUFFIX", "DOMAIN-SUFFIX（域名后缀）")
o:value("DOMAIN", "DOMAIN（精确域名）")
o:value("DOMAIN-KEYWORD", "DOMAIN-KEYWORD（域名关键词）")
o:value("IP-CIDR", "IP-CIDR（IPv4 网段）")
o:value("IP-CIDR6", "IP-CIDR6（IPv6 网段）")
o:value("DST-PORT", "DST-PORT（目标端口）")
o.default = "DOMAIN-SUFFIX"

o = s:option(Value, "value", translate("匹配内容"))
o.rmempty = false
o.placeholder = "如：openai.com 或 1.1.1.0/24"
o.validate = function(self, value)
    if not value then return nil, translate("匹配内容不能为空") end
    local v = value:gsub("^%s+", ""):gsub("%s+$", "")
    if v == "" or v:find("[,%s\r\n]") then
        return nil, translate("匹配内容不可包含空格、逗号或换行符")
    end
    return v
end

o = s:option(Value, "target", translate("目标策略 / 代理组"))
o.rmempty = false
for _, g in ipairs(get_policy_groups()) do
    o:value(g, g)
end
o.default = "DIRECT"

o = s:option(Flag, "no_resolve", translate("no-resolve"), translate("仅对 IP-CIDR/IP-CIDR6 生效，避免多余 DNS 解析"))
o.rmempty = false
o.default = "1"

o = s:option(Value, "comment", translate("备注说明"))
o.placeholder = "如：指定 AI 节点"

function m.on_after_commit(self)
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1 &")
end

return m
