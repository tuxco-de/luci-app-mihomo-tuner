include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-mihomo-tuner
PKG_VERSION:=2.0.0
PKG_RELEASE:=1

LUCI_TITLE:=LuCI Mihomo Tuner (Smart Policy, MATCH Guard, Auto-Rules & CF Node Optimizer)
LUCI_DESCRIPTION:=OpenWrt/iStoreOS Mihomo (Meta Smart) non-intrusive tuning suite featuring Smart policy optimization, MATCH fallback traffic auto-probing & dynamic hot-reload rules, automated routing rules, and Cloudflare CDN proxy-node IP optimization.
LUCI_DEPENDS:=+curl +dnsmasq +luci-base +luci-compat +luci-lib-jsonc

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
