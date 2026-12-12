#!/bin/sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "Installing luci-app-mihomo-tuner (Mihomo 优化)..."

# 0. Migrate config & data from legacy luci-app-cf-speedtest if present
if [ ! -f /etc/config/mihomo_tuner ] && [ -f /etc/config/cf_speedtest ]; then
    echo "Migrating legacy UCI config /etc/config/cf_speedtest -> /etc/config/mihomo_tuner..."
    sed 's/^config cf_speedtest/config mihomo_tuner/g' /etc/config/cf_speedtest > /etc/config/mihomo_tuner
fi

if [ ! -f /etc/mihomo_tuner/match_records.json ] && [ -f /etc/cf_speedtest/match_records.json ]; then
    echo "Migrating MATCH records -> /etc/mihomo_tuner/match_records.json..."
    mkdir -p /etc/mihomo_tuner
    cp -f /etc/cf_speedtest/match_records.json /etc/mihomo_tuner/match_records.json
fi
[ -f /etc/mihomo_tuner/match_records.json ] && rm -rf /etc/cf_speedtest

if [ ! -f /var/log/mihomo_tuner.log ] && [ -f /var/log/cf_speedtest.log ]; then
    mv -f /var/log/cf_speedtest.log /var/log/mihomo_tuner.log
fi
rm -f /var/log/cf_speedtest.log

# Clean legacy luci-app-cf-speedtest installation cleanly
if [ -x /etc/init.d/cf_speedtest ]; then
    /etc/init.d/cf_speedtest stop 2>/dev/null || true
    /etc/init.d/cf_speedtest disable 2>/dev/null || true
fi

rm -rf \
    /etc/init.d/cf_speedtest \
    /etc/config/cf_speedtest \
    /usr/share/cf_speedtest \
    /usr/lib/lua/luci/controller/cf_speedtest.lua \
    /usr/lib/lua/luci/model/cbi/cf_speedtest.lua \
    /usr/lib/lua/luci/model/cbi/cf_speedtest_clash.lua \
    /usr/lib/lua/luci/model/cbi/cf_speedtest_match.lua \
    /usr/lib/lua/luci/model/cbi/cf_speedtest_rules.lua \
    /usr/lib/lua/luci/model/cbi/cf_speedtest_sniff.lua \
    /usr/lib/lua/luci/model/cbi/cf_speedtest_hosts.lua \
    /usr/lib/lua/luci/model/cbi/mihomo_tuner_rules.lua \
    /usr/lib/lua/luci/view/mihomo_tuner/rules_panel.htm \
    /usr/lib/lua/luci/view/cf_speedtest \
    /usr/share/luci/menu.d/luci-app-cf-speedtest.json \
    /usr/share/rpcd/acl.d/luci-app-cf-speedtest.json \
    /tmp/hosts/cf_optimal \
    /tmp/cf_oc_proxy_nodes \
    /tmp/cf_oc_managed_state.yml \
    /tmp/cf_speedtest_state \
    /etc/openclash/rule_provider/cf_optimal_direct.yaml \
    /etc/openclash/rule_provider/cf_match_proxy.yaml \
    /etc/openclash/rule_provider/cf_match_proxy_ip.yaml \
    /etc/openclash/rule_provider/cf_match_direct.yaml

if [ -f /etc/crontabs/root ]; then
    sed -i '/cf_speedtest\.sh/d' /etc/crontabs/root 2>/dev/null || true
fi

if [ -f /etc/openclash/custom/openclash_custom_overwrite.sh ]; then
    sed -i '/# BEGIN CF_SPEEDTEST_HOOK/,/# END CF_SPEEDTEST_HOOK/d' /etc/openclash/custom/openclash_custom_overwrite.sh 2>/dev/null || true
fi

if [ -f /etc/hosts ]; then
    tmp_h="/tmp/hosts_mig.$$"
    sed '/# BEGIN CF_OPTIMAL/,/# END CF_OPTIMAL/d' /etc/hosts > "$tmp_h" 2>/dev/null && cat "$tmp_h" > /etc/hosts
    rm -f "$tmp_h"
fi

# 1. LuCI Lua sources, views & static assets
mkdir -p /usr/lib/lua/luci/controller /usr/lib/lua/luci/model/cbi /usr/lib/lua/luci/view/mihomo_tuner /www/luci-static/resources/mihomo_tuner
cp -f "$SCRIPT_DIR/luasrc/controller/mihomo_tuner.lua" /usr/lib/lua/luci/controller/
cp -f "$SCRIPT_DIR/luasrc/model/cbi/mihomo_tuner_"*.lua /usr/lib/lua/luci/model/cbi/
cp -f "$SCRIPT_DIR/luasrc/view/mihomo_tuner/"*.htm /usr/lib/lua/luci/view/mihomo_tuner/
cp -f "$SCRIPT_DIR/root/www/luci-static/resources/mihomo_tuner/"* /www/luci-static/resources/mihomo_tuner/

# 2. Scripts, IP lists, binary, init, menu & ACL
mkdir -p /usr/share/mihomo_tuner /usr/share/luci/menu.d /usr/share/rpcd/acl.d /etc/init.d /etc/config /etc/mihomo_tuner
cp -f "$SCRIPT_DIR/root/usr/share/mihomo_tuner/"* /usr/share/mihomo_tuner/
cp -f "$SCRIPT_DIR/root/usr/share/luci/menu.d/luci-app-mihomo-tuner.json" /usr/share/luci/menu.d/
cp -f "$SCRIPT_DIR/root/usr/share/rpcd/acl.d/luci-app-mihomo-tuner.json" /usr/share/rpcd/acl.d/
cp -f "$SCRIPT_DIR/root/etc/init.d/mihomo_tuner" /etc/init.d/mihomo_tuner

if [ -f "$SCRIPT_DIR/root/usr/bin/cfst" ]; then
    cp -f "$SCRIPT_DIR/root/usr/bin/cfst" /usr/bin/cfst
    chmod +x /usr/bin/cfst
fi

# Preserve existing UCI config if already installed or migrated
if [ ! -f /etc/config/mihomo_tuner ]; then
    cp -f "$SCRIPT_DIR/root/etc/config/mihomo_tuner" /etc/config/mihomo_tuner
fi

chmod +x /etc/init.d/mihomo_tuner \
    /usr/share/mihomo_tuner/mihomo_tuner.sh \
    /usr/share/mihomo_tuner/mt_openclash.lua \
    /usr/share/mihomo_tuner/mt_openclash.rb \
    /usr/share/mihomo_tuner/mt_match_guard.lua \
    /usr/share/mihomo_tuner/mt_match_watcher.lua \
    /usr/share/mihomo_tuner/mt_smart_csv.sh \
    /usr/share/mihomo_tuner/mt_model_mgr.sh

# 3. Clear LuCI cache, sync providers & reload services
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
/etc/init.d/mihomo_tuner enable 2>/dev/null || true
/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua sync >/dev/null 2>&1 || true
/etc/init.d/mihomo_tuner restart 2>/dev/null || /etc/init.d/mihomo_tuner start 2>/dev/null || true

echo "Installation complete! Refresh the LuCI web UI under Services -> Mihomo 优化."
