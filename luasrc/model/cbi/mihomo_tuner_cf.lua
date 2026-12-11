local m, s, o

m = Map("mihomo_tuner", translate("Mihomo 优化 — Cloudflare 代理节点优选"),
    translate("<b>精准定位：</b>仅自动识别并加速 Mihomo 配置中归属 Cloudflare CDN 的代理节点域名（不修改普通网站分流与解析）。自动完成真实链路测速、防 Error 1034 边缘校验、同步写入内核 <code>hosts</code> 并精准断开旧长连接。"))

-- 分组 1：实时仪表盘（最优 IP + Clash CF 代理节点映射表 + 候选节点排行）
s = m:section(TypedSection, "mihomo_tuner", translate("CF 代理节点优选总览"))
s.anonymous = true
s.addremove = false

o = s:option(DummyValue, "_overview")
o.rawhtml = true
o.template = "mihomo_tuner/overview"

-- 分组 2：优选策略与定时调度（按功能子标签分组 + 双列网格）
s = m:section(TypedSection, "mihomo_tuner", translate("优选策略与定时调度"),
    translate("<b>策略建议：</b>大吞吐视频/下载代理节点推荐【🚀 传输速度优先】或【⚖️ 智能均衡模式】；交互/游戏/AI 对话节点推荐【⚡ 响应延迟优先】并启用优先锁定。"))
s.anonymous = true
s.addremove = false

s:tab("strategy", translate("⚡ 优选策略"))
s:tab("schedule", translate("⏱️ 测速参数与定时"))

-- 子标签 1：优选策略
o = s:taboption("strategy", Flag, "enabled", translate("启用 CF 代理节点优选"), translate("关闭并保存后，将自动清理 Mihomo 与系统 Hosts 中由本模块注入的 CF 节点 IP 映射并停用定时测速"))
o.rmempty = false
o.default = "1"

o = s:taboption("strategy", ListValue, "opt_mode", translate("优选策略模式"), translate("速度优先按下载带宽最高选取；智能均衡在带宽达标后选最低延迟；延迟优先支持机房与直连网段锁定"))
o:value("speed", translate("🚀 传输速度优先"))
o:value("balance", translate("⚖️ 智能均衡模式"))
o:value("latency", translate("⚡ 响应延迟优先"))
o.default = "speed"

o = s:taboption("strategy", Value, "min_speed", translate("均衡模式带宽门槛 (MB/s)"), translate("候选节点实测带宽达到此速度后，优先选取其中延迟最低者"))
o:depends("opt_mode", "balance")
o.datatype = "uinteger"
o.default = "5"

o = s:taboption("strategy", Flag, "priority_lock", translate("启用延迟优先锁定"), translate("在响应延迟优先模式下，优先锁定 0 丢包且延迟低于阈值的目标机房或直连网段节点"))
o:depends("opt_mode", "latency")
o.rmempty = false
o.default = "1"

o = s:taboption("strategy", Value, "priority_max_lat", translate("优先锁定延迟门槛 (ms)"), translate("候选节点平均延迟低于或等于此值时触发优先锁定"))
o:depends({ opt_mode = "latency", priority_lock = "1" })
o.datatype = "uinteger"
o.default = "80"

o = s:taboption("strategy", ListValue, "priority_region", translate("优先锁定机房策略"), translate("指定优先锁定的目标数据中心/地区"))
o:depends({ opt_mode = "latency", priority_lock = "1" })
o:value("AUTO", translate("亚太直连优先 (东京/大阪/新加坡/香港/台湾/首尔/曼谷)"))
o:value("NRT", translate("日本东京/大阪 (NRT/HND/KIX) 优先"))
o:value("SIN", translate("新加坡 (SIN) 优先"))
o:value("HKG", translate("中国香港 (HKG) 优先"))
o:value("NONE", translate("不限机房 (仅按延迟门槛与网段优先)"))
o.default = "AUTO"

o = s:taboption("strategy", Value, "priority_ips", translate("优先直连网段池"), translate("以空格分隔的 CIDR 网段；测速时自动合并进候选池，延迟优先模式下命中即可锁定"))
o.default = "172.64.146.0/24 104.18.0.0/16 104.21.0.0/16 2400:cb00:2049::/48 2606:4700:4700::/48"

o = s:taboption("strategy", Value, "speed_url", translate("下载测速地址 (URL)"), translate("执行实际下载带宽压测的文件地址（注意：官方接口 bytes 需小于 100000000）"))
o.default = "https://speed.cloudflare.com/__down?bytes=50000000"
o.validate = function(self, value)
    if not value or value == "" then
        return "https://speed.cloudflare.com/__down?bytes=50000000"
    end
    if not value:match("^https?://[%w%._%-/:%?&#=%%+]+$") then
        return nil, translate("请输入合法的 http:// 或 https:// 测速地址（不可包含空格或特殊命令字符）")
    end
    return value
end

-- 子标签 2：测速参数与定时调度
o = s:taboption("schedule", Flag, "test_ipv6", translate("启用 IPv6 优选"), translate("若本地宽带支持公网 IPv6，可开启双栈同步优选"))
o.rmempty = false
o.default = "0"

o = s:taboption("schedule", ListValue, "test_num", translate("下载测速节点数"), translate("延迟初筛后，从最低延迟起取前 N 个候选节点进行实际下载测速"))
o:value("3", translate("3 个 (轻量快速)"))
o:value("5", translate("5 个 (较均衡)"))
o:value("10", translate("10 个 (深度优选，默认)"))
o:value("15", translate("15 个 (全面深度)"))
o:value("20", translate("20 个 (广域优选，速度优先推荐)"))
o.default = "10"

o = s:taboption("schedule", Value, "max_delay", translate("测速初筛上限 (ms)"), translate("仅对平均延迟低于此门槛的 IP 进行下载测速（默认 300ms）"))
o.datatype = "uinteger"
o.default = "300"

o = s:taboption("schedule", Flag, "cron_enable", translate("启用定时自动测速"))
o.rmempty = false
o.default = "1"

o = s:taboption("schedule", ListValue, "cron_period", translate("定时测速周期"), translate("支持分钟级、小时级短周期及每天定时执行"))
o:depends("cron_enable", "1")
o:value("15m", translate("每 15 分钟"))
o:value("30m", translate("每 30 分钟"))
o:value("1h", translate("每 1 小时"))
o:value("2h", translate("每 2 小时"))
o:value("3h", translate("每 3 小时"))
o:value("4h", translate("每 4 小时"))
o:value("6h", translate("每 6 小时"))
o:value("8h", translate("每 8 小时"))
o:value("12h", translate("每 12 小时"))
o:value("daily", translate("每天固定时间"))
o:value("custom", translate("自定义 Cron 表达式"))
o.default = "2h"

o = s:taboption("schedule", ListValue, "cron_time", translate("每天执行时间"), translate("每天指定整点时间自动测速并刷新本地最优 IP"))
o:depends({ cron_enable = "1", cron_period = "daily" })
for h = 0, 23 do
    o:value(tostring(h), string.format("每天 %02d:00", h))
end
o.default = "4"

o = s:taboption("schedule", Value, "cron_custom", translate("自定义 Cron 表达式"), translate("标准 5 段式 Cron 表达式（仅允许数字与 * / , -），如：*/20 * * * *"))
o:depends({ cron_enable = "1", cron_period = "custom" })
o.placeholder = "*/20 * * * *"
o.validate = function(self, value)
    if not value or value == "" then return "" end
    local fields = {}
    for f in value:gmatch("%S+") do
        if not f:match("^[0-9%*,/%-]+$") then
            return nil, translate("Cron 表达式包含非法字符，仅允许数字和 * / , -")
        end
        fields[#fields + 1] = f
    end
    if #fields ~= 5 then
        return nil, translate("请输入标准 5 段式 Cron 表达式，例如：*/20 * * * *")
    end
    return table.concat(fields, " ")
end

-- 分组 3：实时日志控制台
s = m:section(TypedSection, "mihomo_tuner", translate("实时运行日志"))
s.anonymous = true
s.addremove = false

o = s:option(DummyValue, "_log")
o.rawhtml = true
o.template = "mihomo_tuner/log"

function m.on_after_commit(self)
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh cron >/dev/null 2>&1")
    luci.sys.call("/usr/share/mihomo_tuner/mihomo_tuner.sh apply >/dev/null 2>&1 &")
end

return m
