local json = require "luci.jsonc"

-- Dynamically read current Mihomo Smart group names for dropdown convenience
local function get_smart_group_names()
    local names = {}
    local p = io.popen("/usr/bin/lua /usr/share/mihomo_tuner/mt_openclash.lua status 2>/dev/null")
    if p then
        local raw = p:read("*a") or ""
        p:close()
        local data = json.parse(raw)
        if type(data) == "table" and type(data.smart_groups) == "table" then
            for _, g in ipairs(data.smart_groups) do
                if g.name and g.name ~= "" then
                    names[#names + 1] = g.name
                end
            end
        end
    end
    return names
end

local m, s, o

m = Map("mihomo_tuner", translate("Mihomo 优化 — Smart 策略与内核联动"),
    translate("面向 <b>OpenClash / Mihomo Meta Smart</b> 的非侵入式调优控制中心：提供 Smart 策略组权重与 LightGBM 参数覆写、自动化路由规则热注入、Cloudflare 套壳代理节点优选打通，以及换 IP 精准释放旧长连接。"))

-- 顶部实时状态总览（Mihomo 内核 + LightGBM + Smart 策略组卡片）
s = m:section(TypedSection, "mihomo_tuner")
s.anonymous = true
s.addremove = false

o = s:option(DummyValue, "_clash_dash")
o.rawhtml = true
o.template = "mihomo_tuner/clash_dashboard"

-- 1. OpenClash 内核联动总控
s = m:section(TypedSection, "mihomo_tuner", translate("OpenClash / Mihomo 联动开关"),
    translate("所有修改均作用于运行时配置副本与官方覆写钩子（<code>openclash_custom_overwrite.sh</code>），不触碰原始订阅文件。关闭总开关并保存即可一键回滚至零侵入状态。"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "oc_enable", translate("启用 OpenClash / Mihomo 深度增强"), translate("开启后自动维护覆写钩子并通过 Mihomo REST API 无感热重载配置"))
o.rmempty = false
o.default = "1"

o = s:option(Flag, "oc_sync_hosts", translate("同步 CF 优选 IP 至内核 hosts（仅 Clash 节点）"), translate("自动开启 dns.use-hosts 并将 OpenClash 中的 Cloudflare 套壳代理节点域名映射为最优 IP，不影响普通网站分流"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(Flag, "oc_close_conns", translate("换 IP 时精准断开 CF 代理节点旧连接"), translate("测速或手动切换 CF 优选 IP 后，仅精准断开经过 CF 代理节点的旧长连接，让新 IP 秒级接管"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

-- 2. Mihomo Smart 策略全局增强
s = m:section(TypedSection, "mihomo_tuner", translate("Mihomo Smart 策略增强（全局覆写）"),
    translate("针对 Mihomo 内核中的 <code>type: smart</code> 策略组进行动态参数调优，留空或选择「保持原配置」则不覆盖原 YAML 设置。<br/><b>权重语法示例：</b><code>香港|HK:1.25;日本|JP:1.15;新加坡|SG:1.1;美国|US:0.85</code>（权重 > 1 优先选用，< 1 降权）。"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "smart_enable", translate("启用 Smart 策略增强覆写"), translate("开启后将在同步与 OpenClash 重启时自动应用下方全局及分策略组调优参数"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "0"

o = s:option(ListValue, "smart_strategy", translate("负载均衡策略 (strategy)"), translate("sticky-sessions 可保持同站出口 IP 稳定，防止登录态/风控频繁跳转"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o:value("keep", translate("保持原配置不变"))
o:value("sticky-sessions", translate("sticky-sessions（粘性会话，推荐防风控）"))
o:value("round-robin", translate("round-robin（轮询负载均衡）"))
o.default = "keep"

o = s:option(ListValue, "smart_uselightgbm", translate("LightGBM 模型推理 (uselightgbm)"), translate("启用本地 Model.bin 机器学习模型预测节点质量"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o:value("keep", translate("保持原配置不变"))
o:value("1", translate("强制开启 (true)"))
o:value("0", translate("强制关闭 (false)"))
o.default = "keep"

o = s:option(ListValue, "smart_prefer_asn", translate("按目标 ASN 优先记忆 (prefer-asn)"), translate("开启后 Smart 策略会按目标网站所属 ASN 维度记忆历史最优节点，大幅提升同服务商稳定性"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o:value("keep", translate("保持原配置不变"))
o:value("1", translate("强制开启 (true)"))
o:value("0", translate("强制关闭 (false)"))
o.default = "keep"

o = s:option(ListValue, "smart_collectdata", translate("本地权重数据采集 (collectdata)"), translate("记录连接质量特征至 smart_weight_data.csv（路由器闪存较小可关闭）"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o:value("keep", translate("保持原配置不变"))
o:value("1", translate("强制开启 (true)"))
o:value("0", translate("强制关闭 (false)"))
o.default = "keep"

o = s:option(Value, "smart_tolerance", translate("延迟切换容差 (tolerance, ms)"), translate("留空保持原配置；仅当新节点延迟优势大于该阈值时才切换，推荐 50~100"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o.datatype = "uinteger"
o.placeholder = "如：80（留空保持原值）"

o = s:option(Value, "smart_policy_priority", translate("全局节点权重偏好 (policy-priority)"), translate("按正则匹配节点名并指定权重，多条用英文分号分隔；例如：香港|HK:1.2;日本|JP:1.15;美国|US:0.85"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o.placeholder = "香港|HK:1.2;日本|JP:1.15;新加坡|SG:1.1"

o = s:option(Flag, "smart_boost_cf_nodes", translate("自动为已优选的 CF 代理节点加权"), translate("开启后自动把插件识别并加速的 Cloudflare 套壳代理节点追加至 policy-priority 加权"))
o:depends({ oc_enable = "1", smart_enable = "1" })
o.rmempty = false
o.default = "0"

o = s:option(Value, "smart_cf_weight", translate("CF 优选节点加权系数"), translate("推荐 1.10 ~ 1.30，数值越大 Smart 策略越倾向优先调度已优选的 CF 节点"))
o:depends({ oc_enable = "1", smart_enable = "1", smart_boost_cf_nodes = "1" })
o.default = "1.15"
o.validate = function(self, value)
    if not value or not value:match("^%d+%.?%d*$") then
        return nil, translate("请输入合法的正小数，例如 1.15")
    end
    return value
end

-- 3. 按 Smart 策略组独立精细覆写
s = m:section(TypedSection, "smart_policy", translate("按 Smart 策略组精细调优（可选）"),
    translate("如需针对特定 Smart 策略组（如按下载/流媒体/日常分组分别偏重高带宽或粘性会话）单独覆盖参数，可在此添加对应条目；未列出的策略组将自动沿用上方全局设置。"))
s.template = "cbi/tblsection"
s.anonymous = true
s.addremove = true

o = s:option(Flag, "enabled", translate("启用"))
o.rmempty = false
o.default = "1"

o = s:option(Value, "group", translate("目标 Smart 策略组"))
o.rmempty = false
for _, gname in ipairs(get_smart_group_names()) do
    o:value(gname, gname)
end
o.placeholder = "从下拉选择或输入 Smart 策略组名"

o = s:option(ListValue, "strategy", translate("策略模式"))
o:value("keep", translate("保持"))
o:value("sticky-sessions", "sticky-sessions")
o:value("round-robin", "round-robin")
o.default = "keep"

o = s:option(ListValue, "prefer_asn", translate("Prefer ASN"))
o:value("keep", translate("保持"))
o:value("1", translate("开启"))
o:value("0", translate("关闭"))
o.default = "keep"

o = s:option(Value, "tolerance", translate("容差(ms)"))
o.datatype = "uinteger"
o.placeholder = "如 80"

o = s:option(Value, "policy_priority", translate("专属权重偏好 (policy-priority)"))
o.placeholder = "如：香港|HK:1.25;日本|JP:1.15"

function m.on_after_commit(self)
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1 &")
end

return m
