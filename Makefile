include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-mihomo-tuner
PKG_VERSION:=2.0.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=Veegn <veegn.me@gmail.com>

# Prevent OpenWrt sstrip from corrupting bundled statically-linked Go binary (cfst)
RSTRIP:=:

LUCI_TITLE:=LuCI Mihomo Tuner (Smart Policy, MATCH Guard, LightGBM & CF Node Optimizer)
LUCI_DESCRIPTION:=OpenWrt/iStoreOS Mihomo (Meta Smart) non-intrusive tuning suite featuring Smart policy optimization, LightGBM dataset governance & custom Model.bin management, MATCH fallback traffic auto-probing & dynamic hot-reload rules, and Cloudflare CDN proxy-node IP optimization.
LUCI_DEPENDS:=+curl +dnsmasq +luci-base +luci-compat +luci-lib-jsonc +ruby +ruby-yaml

define Package/$(PKG_NAME)/conffiles
/etc/config/mihomo_tuner
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ ! -f /etc/config/mihomo_tuner ] && [ -f /etc/config/cf_speedtest ]; then
	sed 's/^config cf_speedtest/config mihomo_tuner/g' /etc/config/cf_speedtest > /etc/config/mihomo_tuner
fi
if [ ! -f /etc/mihomo_tuner/match_records.json ] && [ -f /etc/cf_speedtest/match_records.json ]; then
	mkdir -p /etc/mihomo_tuner
	cp -f /etc/cf_speedtest/match_records.json /etc/mihomo_tuner/match_records.json
fi
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null || true
/etc/init.d/mihomo_tuner enable 2>/dev/null || true
/usr/bin/lua /usr/share/mihomo_tuner/mt_match_guard.lua sync >/dev/null 2>&1 || true
/etc/init.d/mihomo_tuner start 2>/dev/null || true
exit 0
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/mihomo_tuner stop 2>/dev/null || true
/etc/init.d/mihomo_tuner disable 2>/dev/null || true
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
