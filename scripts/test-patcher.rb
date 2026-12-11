#!/usr/bin/env ruby
# frozen_string_literal: true

require 'tmpdir'
require 'yaml'
require 'open3'

ROOT = File.expand_path('..', __dir__)
PATCHER = File.join(ROOT, 'root/usr/share/mihomo_tuner/mt_openclash.rb')

def assert(cond, msg)
  raise "ASSERTION FAILED: #{msg}" unless cond
end

def run_patcher(env, *args)
  out, err, status = Open3.capture3(env, 'ruby', PATCHER, *args)
  raise "Patcher failed (rc=#{status.exitstatus}): #{err}\n#{out}" unless status.success?
  out
end

Dir.mktmpdir do |dir|
  env = { 'MT_MANAGED_STATE_FILE' => File.join(dir, 'managed_state.yml') }
  # 1. Setup synthetic blacklist-mode subscription with proxy-providers, Smart group, and legacy cf_* leftovers
  prov_path = File.join(dir, 'airport_nodes.yaml')
  File.write(prov_path, <<~YAML)
    proxies:
      - name: "CF-Provider-1"
        type: vless
        server: "node1.cf-provider.example"
      - name: "Raw-IP-Node"
        type: vless
        server: "1.2.3.4"
  YAML

  sub_path = File.join(dir, 'runtime.yaml')
  File.write(sub_path, <<~YAML)
    proxies:
      - name: "CF-Inline-1"
        type: trojan
        server: "node2.cf-inline.example"
    proxy-providers:
      airport:
        type: http
        path: "#{prov_path}"
    proxy-groups:
      - name: "Global-Proxy"
        type: select
        proxies: ["Smart-Auto"]
      - name: "Smart-Auto"
        type: smart
        uselightgbm: true
        tolerance: 100
        filter: "(?i)hk|jp"
        proxies: ["CF-Inline-1"]
    rule-providers:
      cf_optimal_direct:
        type: file
        path: "./rule_provider/cf_optimal_direct.yaml"
      cf_match_proxy:
        type: file
        path: "./rule_provider/cf_match_proxy.yaml"
    listeners:
      - name: cf-match-probe
        type: http
        port: 17899
        listen: 127.0.0.1
        proxy: OldGroup
    rules:
      - "GEOIP,private,DIRECT,no-resolve"
      - "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"
      - "RULE-SET,cf_optimal_direct,DIRECT"
      - "DOMAIN-SUFFIX,google.com,Global-Proxy"
      - "RULE-SET,cf_match_proxy,OldGroup"
      - "MATCH,DIRECT"
  YAML

  # Test 1: discover reads BOTH inline proxies and proxy-providers, skipping raw IPs
  disc_out = run_patcher(env, 'discover', sub_path)
  assert(disc_out.include?('CF-Inline-1|node2.cf-inline.example|trojan'), 'discover missing inline proxy')
  assert(disc_out.include?('CF-Provider-1|node1.cf-provider.example|vless'), 'discover missing proxy-provider proxy')
  assert(!disc_out.include?('Raw-IP-Node'), 'discover should skip raw IP server')

  # Test 2: inspect_smart parses Smart group fields cleanly
  smart_out = run_patcher(env, 'inspect_smart', sub_path)
  assert(smart_out.include?("Smart-Auto\t\ttrue\t\t\t100\t\t(?i)hk|jp"), "inspect_smart unexpected output: #{smart_out.inspect}")

  # Test 3: patch with stale target fallback, private rule ordering, Smart override, legacy cleanup, no YAML aliases
  hosts_file = File.join(dir, 'hosts.txt')
  smart_file = File.join(dir, 'smart.txt')
  rules_file = File.join(dir, 'rules.txt')

  File.write(hosts_file, "node1.cf-provider.example\nnode2.cf-inline.example\n")
  File.write(smart_file, "*\tsticky-sessions\t1\t0\t1\t80\tHK:1.2\tCF-Inline-1:1.15\n")
  File.write(rules_file, "DOMAIN-SUFFIX\tstale.test\tNonExistentGroup\t1\nDOMAIN-SUFFIX\tvalid.test\tGlobal-Proxy\t1\n")

  patch_out = run_patcher(env, 'patch', sub_path, '104.18.10.10', '2606:4700::1', '1', hosts_file, smart_file, rules_file, '1|🚀 节点选择|1')
  assert(patch_out.include?('cf_node_hosts=2'), "Expected 2 hosts: #{patch_out}")
  assert(patch_out.include?('rules=1 skipped_rules=1'), "Expected 1 applied + 1 skipped rule: #{patch_out}")
  assert(patch_out.include?('smart=1'), "Expected 1 smart group patched: #{patch_out}")
  assert(patch_out.include?('match_target=Global-Proxy'), "Expected auto fallback to Global-Proxy: #{patch_out}")

  raw_yaml = File.read(sub_path)
  assert(!raw_yaml.match?(/^\s*&[0-9]| \*[0-9]/), 'YAML dump must not contain anchors/aliases')

  d = YAML.load_file(sub_path)
  assert(d['dns']['use-hosts'] == true, 'dns.use-hosts should be true')
  assert(d['hosts']['node1.cf-provider.example'] == ['104.18.10.10', '2606:4700::1'], 'node1 host mismatch')
  assert(d['hosts']['node2.cf-inline.example'] == ['104.18.10.10', '2606:4700::1'], 'node2 host mismatch')

  # Legacy cf_* entries removed
  assert(!d['rule-providers'].key?('cf_optimal_direct'), 'legacy cf_optimal_direct not removed')
  assert(!d['rule-providers'].key?('cf_match_proxy'), 'legacy cf_match_proxy not removed')
  assert(d['rule-providers'].key?('mt_match_proxy'), 'mt_match_proxy missing')
  assert(d['rule-providers'].key?('mt_match_proxy_ip'), 'mt_match_proxy_ip missing')
  assert(d['rule-providers'].key?('mt_match_direct'), 'mt_match_direct missing')

  # Auto rule inserted right after private rules (index 2)
  assert(d['rules'].index('DOMAIN-SUFFIX,valid.test,Global-Proxy') == 2, "auto rule wrong index: #{d['rules'].inspect}")
  assert(!d['rules'].any? { |r| r.include?('NonExistentGroup') }, 'invalid auto rule should be skipped')

  # MATCH rules mounted right before MATCH,DIRECT
  match_idx = d['rules'].index('MATCH,DIRECT')
  assert(d['rules'][match_idx - 3] == 'RULE-SET,mt_match_proxy,Global-Proxy', 'mt_match_proxy rule order wrong')
  assert(d['rules'][match_idx - 2] == 'RULE-SET,mt_match_proxy_ip,Global-Proxy,no-resolve', 'mt_match_proxy_ip rule order wrong')
  assert(d['rules'][match_idx - 1] == 'RULE-SET,mt_match_direct,DIRECT', 'mt_match_direct rule order wrong')

  # Probe listener replaced cf-match-probe with mt-match-probe
  assert(d['listeners'].size == 1, "expected 1 listener: #{d['listeners'].inspect}")
  assert(d['listeners'][0]['name'] == 'mt-match-probe' && d['listeners'][0]['proxy'] == 'Global-Proxy', 'probe listener mismatch')

  # Smart group fields updated
  sg = d['proxy-groups'].find { |g| g['name'] == 'Smart-Auto' }
  assert(sg['strategy'] == 'sticky-sessions', 'smart strategy mismatch')
  assert(sg['prefer-asn'] == true && sg['collectdata'] == false && sg['tolerance'] == 80, 'smart flags mismatch')
  assert(sg['policy-priority'] == 'HK:1.2;CF-Inline-1:1.15', "smart policy-priority mismatch: #{sg['policy-priority']}")

  # Test 4: Disabling match_guard cleanly unmounts providers, rules, and empty listeners
  run_patcher(env, 'patch', sub_path, '104.18.10.10', '', '1', hosts_file, '', '', '0||0')
  d2 = YAML.load_file(sub_path)
  assert(!d2['rule-providers'].key?('mt_match_proxy'), 'mt_match_proxy should be removed when disabled')
  assert(!d2.key?('listeners'), 'empty listeners array should be deleted when disabled')
  assert(!d2['rules'].any? { |r| r.include?('mt_match_') }, 'mt_match rules should be removed when disabled')

  puts 'ALL mt_openclash.rb UNIT TESTS PASSED!'
end
