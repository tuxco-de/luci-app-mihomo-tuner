# luci-app-mihomo-tuner（Mihomo 优化）

[![CI & Release](https://github.com/tuxco-de/luci-app-mihomo-tuner/actions/workflows/ci.yml/badge.svg)](https://github.com/tuxco-de/luci-app-mihomo-tuner/actions/workflows/ci.yml)

> 面向 **OpenWrt / iStoreOS + OpenClash (Mihomo Meta Smart)** 的非侵入式高内聚调优套件。支持从旧版 `luci-app-cf-speedtest` 自动无损迁移配置与漏网记录。

---

## 核心模块（3 标签页精简架构）

1. **🧠 Smart 策略与联动（`clash`）**
   - 实时展示 Mihomo 内核版本、运行模式、活跃连接数、LightGBM 模型（`Model.bin` 树数 / 策略画像 / R² / RMSE）与 `smart_weight_data.csv` 数据质量状态。
   - 支持全局及按 Smart 策略组独立调优 `strategy`（`sticky-sessions` / `round-robin`）、`uselightgbm`、`prefer-asn`、`collectdata`、`tolerance`、`policy-priority`，并支持自动为已优选的 CF 代理节点加权。
   - **Smart 权重数据治理**：流式 `awk` 剔除 DNS/DoT/DoH、零下载微连接与同秒重复噪声，按天/行数裁剪并在轮转前自动 gzip 归档，防止撞到 Mihomo 100 MB 停写上限。
   - **专属 LightGBM `Model.bin` 闭环**：内置双目标训练脚本（`ml/train_smart_gbm.py`，单模型决策树自动分叉兼顾「下载加速」吞吐优先与「解锁稳态」可靠粘性）、云端训练 Workflow、路由器端校验/自动备份/URL 热部署与一键回滚。

2. **🎯 漏网流量优化（`match`）**
   - 定时轻量巡检 Mihomo 经过 `MATCH` 兜底规则的域名与公网纯 IP，持久化记录至 `/etc/mihomo_tuner/match_records.json`。
   - 自动发起**非代理直连（`nobody` + 国内公网 DNS）**与**独立代理探针（回环监听器 `127.0.0.1:17899` 直连目标代理组，兼容黑名单 `MATCH,DIRECT` 订阅，自动降级至 `mixed-port`）**双链路连通性实测，支持 HTTP/HTTPS 与非 HTTP TCP 端口隧道探测。
   - 自动校验并适配当前订阅的主代理策略组（换订阅不报错），将「非代理不可访问 + 代理可访问」的域名和 IP 写入动态规则集（`mt_match_proxy.yaml` / `mt_match_proxy_ip.yaml`，挂载在 `MATCH` 正上方），并通过 `PUT /providers/rules/...` 实现 Mihomo **零断网原地热加载**。

3. **🚀 CF 节点优选（`cf`）**
   - **仅针对 OpenClash 中的 Cloudflare CDN 代理节点域名生效**（同时兼容内联 `proxies:` 与 `proxy-providers:` 节点集，不干扰普通网站分流与解析）。
   - 支持 IPv4 / IPv6 双栈测速、三大优选策略（速度优先 / 智能均衡 / 延迟优先锁定）、防 Error 1034 边缘校验、候选节点排行一键切换，以及语义高亮实时日志控制台。

---

## 目录结构

```text
luci-app-mihomo-tuner/
├── .github/workflows/ci.yml                            # GitHub Actions 语法校验、单测、多架构 .ipk 构建与自动发版
├── Makefile
├── install.sh                                          # 一键部署并自动迁移清理旧版 cf_speedtest
├── scripts/
│   ├── build-ipk.sh                                    # OpenWrt .ipk 与便携压缩包构建脚本
│   └── test-patcher.rb                                 # mt_openclash.rb 多订阅兼容自动化单测
├── luasrc/
│   ├── controller/mihomo_tuner.lua                     # 3 标签路由与 Mihomo / MATCH / GBM / CF API
│   ├── model/cbi/
│   │   ├── mihomo_tuner_clash.lua                      # Tab 1: Smart 策略与联动
│   │   ├── mihomo_tuner_match.lua                      # Tab 2: 漏网流量优化 (MATCH)
│   │   └── mihomo_tuner_cf.lua                         # Tab 3: CF 节点优选
│   └── view/mihomo_tuner/
│       ├── theme.htm                                   # 统一自定义设计系统、CSRF 封装与交互增强引擎
│       ├── clash_dashboard.htm                         # Smart 策略组实时状态总览
│       ├── group_toggle.htm                            # 策略组临时停用（模式 A 无损暂存）面板
│       ├── gbm_workbench.htm                           # LightGBM 模型与数据集双列工作台
│       ├── match_guard.htm                             # 漏网流量双链路实测与热更新面板
│       ├── overview.htm                                # CF 节点优选仪表盘与代理节点映射表
│       └── log.htm                                     # 语义高亮实时日志控制台
└── root/
    ├── etc/
    │   ├── config/mihomo_tuner
    │   └── init.d/mihomo_tuner
    ├── www/luci-static/resources/mihomo_tuner/tuner.css
    └── usr/
        └── share/
            ├── mihomo_tuner/
            │   ├── mihomo_tuner.sh                     # CF 节点测速、防 1034 校验与同步主脚本
            │   ├── mt_common.lua                       # 共享 Lua 工具库（安全 API、锁、校验与解析）
            │   ├── mt_openclash.rb                     # Mihomo 运行时 YAML 安全覆写与巡检引擎
            │   ├── mt_openclash.lua                    # Mihomo REST API 客户端与元数据缓存层
            │   ├── mt_match_guard.lua                  # MATCH 漏网流量并发双链路探测与热加载引擎
            │   ├── mt_match_watcher.lua                # 基于 nixio 原生 Socket 的实时 /logs 捕获守护
            │   ├── mt_smart_csv.sh                     # Smart 权重 CSV 流式去噪、轮转与归档脚本
            │   ├── mt_model_mgr.sh                     # LightGBM Model.bin 校验、备份与热部署管理
            │   ├── ip.txt                              # 共享代理 IPv4 网段池
            │   └── ipv6.txt                            # IPv6 优选网段池
            ├── luci/menu.d/luci-app-mihomo-tuner.json
            └── rpcd/acl.d/luci-app-mihomo-tuner.json
```

---

## 快速安装与自动构建

### 1. 通过 GitHub Releases 安装 `.apk` / `.ipk`（推荐）
前往 [Releases](https://github.com/tuxco-de/luci-app-mihomo-tuner/releases) 下载对应路由器架构的安装包（`x86_64` / `arm64` / `armv7` / `all-nocfst`），上传至路由器 `/tmp` 目录后执行：

- **OpenWrt 25.12+ / Snapshot（`apk`）**：
  ```bash
  apk update
  apk add --allow-untrusted /tmp/luci-app-mihomo-tuner_*.apk
  ```
- **OpenWrt 24.10 及以下 / iStoreOS（`opkg`）**：
  ```bash
  opkg update
  opkg install /tmp/luci-app-mihomo-tuner_*.ipk
  ```

### 2. 源码一键直装
```bash
tar --exclude='.git' --exclude='.DS_Store' -czf - . | ssh root@<router-ip> '
  rm -rf /tmp/luci-app-mihomo-tuner && mkdir -p /tmp/luci-app-mihomo-tuner &&
  tar -xzf - -C /tmp/luci-app-mihomo-tuner &&
  sh /tmp/luci-app-mihomo-tuner/install.sh &&
  rm -rf /tmp/luci-app-mihomo-tuner
'
```

### 3. 本地打包与 CI 发版
```bash
# 本地运行全套单测并构建无二进制 .ipk（如需打包特定架构 cfst，请额外传入 --arch x86_64 --cfst /path/to/cfst）
ruby scripts/test-patcher.rb
bash scripts/test-smart-csv.sh
lua scripts/test-lua-units.lua
./scripts/build-ipk.sh --arch all

# 推送版本标签自动触发 GitHub Actions 多架构构建并发布 Release
git tag v2.0.0 && git push origin v2.0.0
```

### 4. 训练并部署专属双目标 LightGBM `Model.bin`
```bash
# 方式 A：本地一键从路由器拉取干净样本 → 双目标训练 → 校验热部署（自动备份原官方模型）
pip install -r ml/requirements.txt
./scripts/deploy-model.sh root@<router-ip> --profile dual

# 方式 B：离线手动指定数据集训练（支持 dual / download / unlock / balanced）
python3 ml/train_smart_gbm.py --input smart_weight_*.csv.gz --output Model.bin --profile dual

# 方式 C：在 GitHub Actions 运行 "Train Personalized Smart Model.bin" 云端训练，
#         再到 LuCI「Mihomo 优化 → Smart 策略与联动」粘贴模型 URL 一键校验热部署
```
