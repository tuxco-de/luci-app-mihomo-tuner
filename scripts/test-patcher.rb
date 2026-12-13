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

  # Test 3: patch with stale target fallback, Smart override, legacy cleanup, no YAML aliases
  hosts_file = File.join(dir, 'hosts.txt')
  smart_file = File.join(dir, 'smart.txt')

  File.write(hosts_file, "node1.cf-provider.example\nnode2.cf-inline.example\n")
  File.write(smart_file, "*\tsticky-sessions\t1\t0\t1\t80\tHK:1.2\tCF-Inline-1:1.15\n")

  patch_out = run_patcher(env, 'patch', sub_path, '104.18.10.10', '2606:4700::1', '1', hosts_file, smart_file, '1|🚀 节点选择|1')
  assert(patch_out.include?('cf_node_hosts=2'), "Expected 2 hosts: #{patch_out}")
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
  run_patcher(env, 'patch', sub_path, '104.18.10.10', '', '1', hosts_file, '', '0||0')
  d2 = YAML.load_file(sub_path)
  assert(!d2['rule-providers'].key?('mt_match_proxy'), 'mt_match_proxy should be removed when disabled')
  assert(!d2.key?('listeners'), 'empty listeners array should be deleted when disabled')
  assert(!d2['rules'].any? { |r| r.include?('mt_match_') }, 'mt_match rules should be removed when disabled')

  # Test 5: Mode A temporary proxy-group shelving, protection guards, idempotency & lossless restore
  sub2_path = File.join(dir, 'runtime_shelve.yaml')
  env2 = { 'MT_MANAGED_STATE_FILE' => File.join(dir, 'managed_state_2.yml') }
  original_yaml = <<~YAML
    proxy-groups:
      - name: "🚀 节点选择"
        type: select
        proxies: ["⚡ 自动选择", "🌐 非中国"]
      - name: "⚡ 自动选择"
        type: smart
        include-all-proxies: true
      - name: "🌐 非中国"
        type: select
        proxies: ["🚀 节点选择", "DIRECT"]
      - name: "🐟 漏网之鱼"
        type: select
        proxies: ["DIRECT", "🚀 节点选择"]
    rules:
      - "GEOIP,private,DIRECT,no-resolve"
      - "DOMAIN-SUFFIX,idcflare.com,🌐 非中国"
      - "DOMAIN-SUFFIX,linux.do,🌐 非中国"
      - "AND,((DOMAIN-SUFFIX,example.org),(DST-PORT,443)),🌐 非中国"
      - "RULE-SET,geolocation-!cn,🌐 非中国,no-resolve"
      - "RULE-SET,cn,DIRECT"
      - "MATCH,🐟 漏网之鱼"
  YAML
  File.write(sub2_path, original_yaml)

  # 5a. inspect_groups identifies protected groups and counts rules accurately
  ig_out = run_patcher(env2, 'inspect_groups', sub2_path, '1|🚀 节点选择|0')
  assert(ig_out.include?("🌐 非中国\tselect\t0\t4\t1\t0\t\t"), "inspect_groups 非中国 mismatch: #{ig_out}")
  assert(ig_out.include?("🐟 漏网之鱼\tselect\t0\t0\t0\t1\tMATCH 兜底策略组\t"), "inspect_groups MATCH protection mismatch: #{ig_out}")
  assert(ig_out.include?("🚀 节点选择\tselect\t0\t0\t2\t1\t漏网优化代理目标\t"), "inspect_groups mg_target protection mismatch: #{ig_out}")

  # 5b. Shelve 🌐 非中国 (and verify protected 🐟 漏网之鱼 / 🚀 节点选择 are refused)
  dis_file = File.join(dir, 'disabled.txt')
  File.write(dis_file, "🌐 非中国\n🐟 漏网之鱼\n🚀 节点选择\n")
  sh_out = run_patcher(env2, 'patch', sub2_path, '', '', '0', '', '', '1|🚀 节点选择|0', dis_file)
  assert(sh_out.include?('disabled_groups=1 shelved_rules=4'), "Expected 1 shelved group and 4 rules: #{sh_out}")

  ds = YAML.load_file(sub2_path)
  gnames = ds['proxy-groups'].map { |g| g['name'] }
  assert(!gnames.include?('🌐 非中国'), '🌐 非中国 should be removed from proxy-groups')
  assert(gnames.include?('🐟 漏网之鱼') && gnames.include?('🚀 节点选择'), 'Protected groups must remain active')
  main_grp = ds['proxy-groups'].find { |g| g['name'] == '🚀 节点选择' }
  assert(!main_grp['proxies'].include?('🌐 非中国'), 'Dangling parent reference to 🌐 非中国 must be removed')
  assert(!ds['rules'].any? { |r| r.include?('🌐 非中国') }, 'All rules targeting 🌐 非中国 must be skipped')
  assert(ds['rules'].include?('RULE-SET,cn,DIRECT'), 'Non-matching rules must remain intact')

  # 5c. inspect_groups & inspect_all still list shelved group with disabled=1 and rule_count=4
  ig_shelved = run_patcher(env2, 'inspect_groups', sub2_path, '1|🚀 节点选择|0')
  assert(ig_shelved.include?("🌐 非中国\tselect\t1\t4\t1\t0\t\t"), "inspect_groups shelved row mismatch: #{ig_shelved}")

  ia_out = run_patcher(env2, 'inspect_all', sub2_path, '1|🚀 节点选择|0')
  assert(ia_out.include?("S\t⚡ 自动选择\t"), "inspect_all missing smart group row: #{ia_out}")
  assert(ia_out.include?("G\t🌐 非中国\tselect\t1\t4\t1\t0\t\t"), "inspect_all missing shelved group row: #{ia_out}")
  assert(ia_out.include?("G\t🐟 漏网之鱼\tselect\t0\t0\t0\t1\tMATCH 兜底策略组\t"), "inspect_all missing protected group row: #{ia_out}")

  # 5d. Idempotent re-patch while still disabled keeps snapshot intact
  sh_out2 = run_patcher(env2, 'patch', sub2_path, '', '', '0', '', '', '1|🚀 节点选择|0', dis_file)
  assert(sh_out2.include?('disabled_groups=1 shelved_rules=4'), "Idempotent re-patch lost shelved state: #{sh_out2}")

  # 5e. Restoring 🌐 非中国 brings back exact group, parent_ref, and exact rule order
  File.write(dis_file, '')
  rest_out = run_patcher(env2, 'patch', sub2_path, '', '', '0', '', '', '1|🚀 节点选择|0', dis_file)
  assert(rest_out.include?('disabled_groups=0 shelved_rules=0'), "Expected 0 disabled groups after restore: #{rest_out}")

  dr = YAML.load_file(sub2_path)
  assert(dr['proxy-groups'].map { |g| g['name'] } == ['🚀 节点选择', '⚡ 自动选择', '🌐 非中国', '🐟 漏网之鱼'],
         "Restored proxy-groups order mismatch: #{dr['proxy-groups'].map { |g| g['name'] }.inspect}")
  restored_main = dr['proxy-groups'].find { |g| g['name'] == '🚀 节点选择' }
  assert(restored_main['proxies'] == ['⚡ 自动选择', '🌐 非中国'], "Restored parent_refs mismatch: #{restored_main['proxies'].inspect}")
  non_mt_rules = dr['rules'].reject { |r| r.start_with?('RULE-SET,mt_match_') }
  expected_rules = [
    'GEOIP,private,DIRECT,no-resolve',
    'DOMAIN-SUFFIX,idcflare.com,🌐 非中国',
    'DOMAIN-SUFFIX,linux.do,🌐 非中国',
    'AND,((DOMAIN-SUFFIX,example.org),(DST-PORT,443)),🌐 非中国',
    'RULE-SET,geolocation-!cn,🌐 非中国,no-resolve',
    'RULE-SET,cn,DIRECT',
    'MATCH,🐟 漏网之鱼'
  ]
  assert(non_mt_rules == expected_rules, "Restored rules order mismatch:\ngot: #{non_mt_rules.inspect}\nexp: #{expected_rules.inspect}")

  # 5f. Fresh YAML regenerated by OpenClash while group is disabled re-shelves cleanly without duplicating
  File.write(dis_file, "🌐 非中国\n")
  run_patcher(env2, 'patch', sub2_path, '', '', '0', '', '', '1|🚀 节点选择|0', dis_file)
  File.write(sub2_path, original_yaml) # Simulate OpenClash restart regenerating YAML
  fresh_out = run_patcher(env2, 'patch', sub2_path, '', '', '0', '', '', '1|🚀 节点选择|0', dis_file)
  assert(fresh_out.include?('disabled_groups=1 shelved_rules=4'), "Fresh YAML re-shelve failed: #{fresh_out}")
  df = YAML.load_file(sub2_path)
  assert(!df['proxy-groups'].any? { |g| g['name'] == '🌐 非中国' }, 'Fresh YAML should re-shelve 🌐 非中国')

  # Test 6: YAML safe_load supports standard aliases while rejecting arbitrary Ruby object deserialization
  alias_yaml = File.join(dir, 'alias.yaml')
  File.write(alias_yaml, <<~YAML)
    p: &base
      type: select
      proxies: ["DIRECT"]
    proxy-groups:
      - name: "AliasGroup"
        <<: *base
    rules:
      - "MATCH,DIRECT"
  YAML
  alias_out = run_patcher(env2, 'inspect_groups', alias_yaml, '0||0')
  assert(alias_out.include?("AliasGroup\tselect\t"), "YAML aliases should still be supported: #{alias_out}")

  unsafe_yaml = File.join(dir, 'unsafe.yaml')
  File.write(unsafe_yaml, "--- !ruby/object:Gem::Requirement\nrequirements: []\n")
  _, _, unsafe_st = Open3.capture3(env2, 'ruby', PATCHER, 'discover', unsafe_yaml)
  assert(!unsafe_st.success?, 'Unsafe arbitrary Ruby object tag in YAML must be rejected')

  puts 'ALL mt_openclash.rb UNIT TESTS PASSED!'
end
