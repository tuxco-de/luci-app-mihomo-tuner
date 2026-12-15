#!/usr/bin/env lua
-- Unit tests for root/usr/share/mihomo_tuner/mt_common.lua (Lua 5.1+ compatible)

local script_dir = arg[0]:match("^(.*)/[^/]+$") or "."
package.path = script_dir .. "/../root/usr/share/mihomo_tuner/?.lua;" .. package.path

local mt = require "mt_common"

local function eq(got, exp, msg)
    if got ~= exp then
        error(string.format("ASSERTION FAILED (%s): got=%s exp=%s", msg, tostring(got), tostring(exp)), 2)
    end
end

-- 1. shell_quote
eq(mt.shell_quote("abc"), "'abc'", "simple shell_quote")
eq(mt.shell_quote("a'b"), "'a'\\''b'", "single quote escaping")
eq(mt.shell_quote(""), "''", "empty shell_quote")

-- 2. is_private_or_reserved_ip
eq(mt.is_private_or_reserved_ip("127.0.0.1"), true, "loopback v4")
eq(mt.is_private_or_reserved_ip("10.0.0.1"), true, "rfc1918 10/8")
eq(mt.is_private_or_reserved_ip("172.16.5.1"), true, "rfc1918 172.16/12")
eq(mt.is_private_or_reserved_ip("192.168.1.1"), true, "rfc1918 192.168/16")
eq(mt.is_private_or_reserved_ip("100.64.0.1"), true, "cgnat")
eq(mt.is_private_or_reserved_ip("198.18.0.1"), true, "fake-ip")
eq(mt.is_private_or_reserved_ip("198.51.100.1"), true, "test-net-2")
eq(mt.is_private_or_reserved_ip("224.0.0.251"), true, "multicast v4")
eq(mt.is_private_or_reserved_ip("1.1.1.1"), false, "public v4")
eq(mt.is_private_or_reserved_ip("104.18.1.2"), false, "cf public v4")
eq(mt.is_private_or_reserved_ip("::1"), true, "loopback v6")
eq(mt.is_private_or_reserved_ip("fe80::1"), true, "link-local v6")
eq(mt.is_private_or_reserved_ip("fd00::1"), true, "ula v6")
eq(mt.is_private_or_reserved_ip("ff02::1"), true, "multicast v6")
eq(mt.is_private_or_reserved_ip("2606:4700::1"), false, "public v6")

-- 3. sanitize_domain & sanitize_ip
eq(mt.sanitize_domain("  WWW.Example.COM. "), "www.example.com", "domain normalization")
eq(mt.sanitize_domain("foo.lan"), nil, "reject .lan")
eq(mt.sanitize_domain("foo.local"), nil, "reject .local")
eq(mt.sanitize_domain("1.2.3.4"), nil, "reject raw IPv4 as domain")
eq(mt.sanitize_domain("bad;rm -rf /"), nil, "reject injection chars")
eq(mt.sanitize_domain("a..b.com"), nil, "reject double dot")

eq(mt.sanitize_ip(" 8.8.8.8 "), "8.8.8.8", "public IPv4")
eq(mt.sanitize_ip("2606:4700:4700::1111"), "2606:4700:4700::1111", "public IPv6")
eq(mt.sanitize_ip("192.168.1.1"), nil, "reject private IPv4")
eq(mt.sanitize_ip("8.8.8.8;id"), nil, "reject shell chars in IP")

-- 4. parse_match_payload (mixed case MATCH / Match / Final, IPv4, IPv6, private filtering)
do
    local k, v, p = mt.parse_match_payload("[TCP] 100.65.165.194:49866 --> www.nodeseek.com:443 match Match using DIRECT")
    eq(k, "domain", "match Match domain kind")
    eq(v, "www.nodeseek.com", "match Match domain key")
    eq(p, 443, "match Match domain port")
end
do
    local k, v, p = mt.parse_match_payload("[TCP] 192.168.1.5:12345 --> api.example.org:8443 match MATCH using Proxy")
    eq(k, "domain", "uppercase MATCH domain kind")
    eq(v, "api.example.org", "uppercase MATCH domain key")
    eq(p, 8443, "uppercase MATCH custom port")
end
do
    local k, v, p = mt.parse_match_payload("[UDP] 192.168.100.171:51234 --> [2606:4700::1]:443 match Final using DIRECT")
    eq(k, "ip", "IPv6 Final kind")
    eq(v, "2606:4700::1", "IPv6 Final key")
    eq(p, 443, "IPv6 Final port")
end
do
    local k = mt.parse_match_payload("[TCP] 192.168.1.2:5000 --> 192.168.1.1:80 match Match using DIRECT")
    eq(k, nil, "private IP ignored")
end
do
    local k = mt.parse_match_payload("[TCP] 192.168.1.2:5000 --> google.com:443 match DOMAIN-SUFFIX using Proxy")
    eq(k, nil, "non-MATCH rule ignored")
end
do
    local k, v, p = mt.parse_match_payload("[TCP] dial 🐟 漏网之鱼 (match Match/) 192.168.100.171:55608 --> noint.net:443 error: dial tcp 172.67.223.195:443: i/o timeout")
    eq(k, "domain", "warning dial-timeout Match kind")
    eq(v, "noint.net", "warning dial-timeout Match domain")
    eq(p, 443, "warning dial-timeout Match port")
end
do
    local k, v, p = mt.parse_match_payload("[UDP] dial 🐟 漏网之鱼 (match Final/) 192.168.100.171:51234 --> [2606:4700::1]:8443 error: i/o timeout")
    eq(k, "ip", "warning dial-timeout Final IPv6 kind")
    eq(v, "2606:4700::1", "warning dial-timeout Final IPv6 key")
    eq(p, 8443, "warning dial-timeout Final IPv6 port")
end
do
    local k = mt.parse_match_payload("[TCP] dial 🚀 节点选择 (match DomainSuffix/cloudflare-dns.com) mihomo --> cloudflare-dns.com:443 error: context canceled")
    eq(k, nil, "warning non-MATCH rule ignored")
end

-- 5. acquire_dir_lock / release_dir_lock (mutual exclusion & stale PID reclaim)
do
    local lock_dir = "/tmp/mt_unit_test_lock_" .. tostring(os.time()) .. ".d"
    mt.release_dir_lock(lock_dir)

    eq(mt.acquire_dir_lock(lock_dir, 0), true, "first lock acquisition succeeds")
    -- Write a dead PID and verify stale lock is reclaimed immediately even with wait_sec = 0
    local pf = io.open(lock_dir .. "/pid", "w")
    pf:write("999999")
    pf:close()
    eq(mt.acquire_dir_lock(lock_dir, 0), true, "stale lock reclaimed immediately with wait_sec=0")

    -- With live PID (1 or current shell), second acquisition with wait_sec=0 must fail
    -- Note: get_self_pid() might not be a real PID on non-nixio Lua, so use `$$` via sh
    local p = io.popen("echo $PPID")
    local live_pid = p and (p:read("*a") or ""):match("(%d+)") or "1"
    if p then p:close() end
    local pf2 = io.open(lock_dir .. "/pid", "w")
    pf2:write(live_pid)
    pf2:close()
    eq(mt.acquire_dir_lock(lock_dir, 0), false, "live lock blocks concurrent acquirer")

    mt.release_dir_lock(lock_dir)
    eq(mt.acquire_dir_lock(lock_dir, 0), true, "lock re-acquirable after release")
    mt.release_dir_lock(lock_dir)
end

-- 6. create_auth_curl_cfg
do
    local cfg = mt.create_auth_curl_cfg('my"secret')
    assert(cfg ~= nil, "auth cfg created")
    local f = io.open(cfg, "r")
    local content = f:read("*a")
    f:close()
    os.remove(cfg)
    eq(content, 'header = "Authorization: Bearer my\\"secret"\n', "auth cfg escaped properly")
end

print("ALL mt_common.lua UNIT TESTS PASSED!")
