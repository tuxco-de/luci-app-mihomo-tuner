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

-- 4. Smart 权重数据 (smart_weight_data.csv) 自动轮转与去噪
s = m:section(TypedSection, "mihomo_tuner", translate("Smart 权重数据治理（轮转与去噪）"),
    translate("Mihomo 的 <code>smart_weight_data.csv</code> 在达到 100 MB 后会停止写入，且易被 DNS/DoT（53/853 端口）和零下载微连接占满。开启自动治理后将流式去噪、按天/行数裁剪并支持轮转前 gzip 归档，持续为 LightGBM 保持高质量训练样本。"))
s.anonymous = true
s.addremove = false

o = s:option(Flag, "csv_auto_enable", translate("启用权重数据定时去噪与轮转"), translate("定时流式清理噪声样本并防止 CSV 撞到 100 MB 上限导致停写"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(ListValue, "csv_schedule", translate("自动治理频率"))
o:depends({ oc_enable = "1", csv_auto_enable = "1" })
o:value("daily", translate("每天凌晨 03:30（推荐）"))
o:value("12h", translate("每 12 小时"))
o:value("6h", translate("每 6 小时"))
o.default = "daily"

o = s:option(ListValue, "csv_max_mb", translate("触发归档轮转体积上限"), translate("文件超过该体积时自动将去噪后的高质量数据 gzip 归档后再裁剪（需低于 Mihomo 100 MB 硬上限）"))
o:depends({ oc_enable = "1", csv_auto_enable = "1" })
o:value("20", translate("20 MB（小闪存路由器推荐）"))
o:value("50", translate("50 MB（推荐默认）"))
o:value("80", translate("80 MB"))
o.default = "50"

o = s:option(Value, "csv_max_rows", translate("活跃 CSV 最大保留干净行数"), translate("去噪后若仍超过该行数，将保留最新的 N 条记录（始终保留完整 40 列标准表头）"))
o:depends({ oc_enable = "1", csv_auto_enable = "1" })
o.datatype = "uinteger"
o.default = "50000"

o = s:option(ListValue, "csv_keep_days", translate("样本保留天数"), translate("丢弃过旧的历史网络特征，防止过时线路数据误导模型"))
o:depends({ oc_enable = "1", csv_auto_enable = "1" })
o:value("7", translate("保留最近 7 天"))
o:value("14", translate("保留最近 14 天（推荐）"))
o:value("30", translate("保留最近 30 天"))
o:value("0", translate("不按天数裁剪（仅按行数与体积）"))
o.default = "14"

o = s:option(Flag, "csv_filter_dns", translate("剔除 DNS / DoT / DoH / NTP 噪声"), translate("过滤 53/853/5353/123 端口及常见 DoH 解析域名产生的海量微小查询样本"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(Flag, "csv_filter_micro", translate("剔除零下载微连接噪声"), translate("过滤无下载载荷、上传 < 10KB 且耗时 < 0.6s 的空连接/探测包（自动保留真实丢包失败样本）"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(Flag, "csv_dedup", translate("合并同秒突发重复样本"), translate("对同一策略组、节点、目标域名与端口在同一秒内的重复记录自动去重"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(Flag, "csv_archive_enable", translate("轮转前自动 gzip 归档干净样本"), translate("归档至 /etc/mihomo_tuner/smart_archives/，方便后续导出用于离线训练专属 Model.bin"))
o:depends("oc_enable", "1")
o.rmempty = false
o.default = "1"

o = s:option(Value, "csv_archive_keep", translate("最多保留归档份数"), translate("超出份数自动清理最早的历史归档压缩包"))
o:depends({ oc_enable = "1", csv_archive_enable = "1" })
o.datatype = "uinteger"
o.default = "3"

function m.on_after_commit(self)
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh cron >/dev/null 2>&1")
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh oc_sync >/dev/null 2>&1 &")
end

return m
