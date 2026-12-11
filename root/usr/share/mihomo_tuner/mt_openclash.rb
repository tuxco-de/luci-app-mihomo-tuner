#!/usr/bin/env ruby
# frozen_string_literal: true

require 'yaml'

MANAGED_STATE_FILE = ENV.fetch('MT_MANAGED_STATE_FILE', '/tmp/mt_oc_managed_state.yml')
PROBE_LISTENER_NAME = 'mt-match-probe'
PROBE_LISTENER_PORT = 17899

def load_yaml(path)
  if YAML.respond_to?(:unsafe_load_file)
    YAML.unsafe_load_file(path)
  else
    YAML.load_file(path)
  end
end

def save_yaml_atomic(path, data)
  tmp = "#{path}.cf_tmp.#{Process.pid}"
  File.open(tmp, 'w') { |f| f.write(YAML.dump(data)) }
  File.chmod(0o644, tmp) rescue nil
  File.rename(tmp, path)
end

def read_lines(path)
  return [] unless path && !path.empty? && File.exist?(path)
  File.readlines(path).map(&:strip).reject { |l| l.empty? || l.start_with?('#') }
end

def read_lower_lines(path)
  read_lines(path).map(&:downcase).uniq
end

def load_managed_state
  default = { 'hosts' => [], 'fake_ip_domains' => [], 'auto_rules' => [] }
  return default unless File.exist?(MANAGED_STATE_FILE)
  st = load_yaml(MANAGED_STATE_FILE)
  return default unless st.is_a?(Hash)
  {
    'hosts' => Array(st['hosts']),
    'fake_ip_domains' => Array(st['fake_ip_domains']),
    'auto_rules' => Array(st['auto_rules'])
  }
rescue StandardError
  { 'hosts' => [], 'fake_ip_domains' => [], 'auto_rules' => [] }
end

def save_managed_state(hosts, auto_rules)
  st = {
    'hosts' => hosts.uniq,
    'fake_ip_domains' => [],
    'auto_rules' => auto_rules.uniq
  }
  save_yaml_atomic(MANAGED_STATE_FILE, st)
rescue StandardError
  nil
end

def parse_bool_override(val)
  case val.to_s.strip.downcase
  when '1', 'true', 'on', 'yes' then true
  when '0', 'false', 'off', 'no' then false
  else nil
  end
end

# Extract proxy entries (name, server domain, type) from both inline `proxies:` and `proxy-providers:` local files
def collect_all_proxies(yaml_path, data)
  proxies = []
  proxies.concat(data['proxies']) if data['proxies'].is_a?(Array)

  if data['proxy-providers'].is_a?(Hash)
    base_dir = File.dirname(yaml_path)
    data['proxy-providers'].each_value do |prov|
      next unless prov.is_a?(Hash)
      rel = prov['path'].to_s.strip
      next if rel.empty?

      candidates = []
      if rel.start_with?('/')
        candidates << rel
      else
        candidates << File.expand_path(rel, base_dir)
        candidates << File.expand_path(rel, '/etc/openclash')
      end
      pfile = candidates.find { |c| File.file?(c) }
      next unless pfile

      begin
        pdata = load_yaml(pfile)
        if pdata.is_a?(Hash) && pdata['proxies'].is_a?(Array)
          proxies.concat(pdata['proxies'])
        elsif pdata.is_a?(Array)
          proxies.concat(pdata)
        end
      rescue StandardError
        # Ignore non-YAML / base64 / encrypted provider files gracefully
        next
      end
    end
  end

  proxies
end

# Validate or auto-detect a safe main proxy group in the current subscription
def resolve_proxy_target(data, requested)
  groups = data['proxy-groups'].is_a?(Array) ? data['proxy-groups'].select { |g| g.is_a?(Hash) && !g['name'].to_s.strip.empty? } : []
  names = groups.map { |g| g['name'].to_s.strip }
  return requested if !requested.empty? && names.include?(requested)

  match_rule = (data['rules'].is_a?(Array) ? data['rules'] : []).reverse.find { |r| r.to_s.strip.upcase.start_with?('MATCH,') }
  match_target = match_rule ? match_rule.to_s.split(',', 3)[1].to_s.strip : ''

  skip_re = /direct|reject|block|domestic|china|cn\b|private|lan\b|国内|直连|广告|拦截|私有|局域网|漏网|兜底|final|other/i

  # 1. Prefer main `select` group (excluding DIRECT/REJECT/domestic/ad/MATCH groups)
  sel = groups.find do |g|
    gname = g['name'].to_s.strip
    g['type'].to_s.downcase == 'select' && gname != match_target && !gname.match?(skip_re)
  end
  return sel['name'].to_s.strip if sel

  # 2. Prefer any smart / url-test / fallback / load-balance group (excluding domestic/ad)
  auto_g = groups.find do |g|
    gname = g['name'].to_s.strip
    %w[smart url-test fallback load-balance].include?(g['type'].to_s.downcase) && !gname.match?(skip_re)
  end
  return auto_g['name'].to_s.strip if auto_g

  # 3. Fallback to MATCH target if it's a valid proxy group (not DIRECT/REJECT)
  return match_target if !match_target.empty? && match_target != 'DIRECT' && match_target != 'REJECT' && names.include?(match_target)

  # 4. Fallback to first select group or first group overall
  any_sel = groups.find { |g| g['type'].to_s.downcase == 'select' }
  return any_sel['name'].to_s.strip if any_sel

  names.first.to_s
end

# Check whether a rule near the top of `rules:` is a local/private/LAN rule
def private_or_lan_rule?(rule_str)
  parts = rule_str.to_s.strip.split(',', 4)
  return false if parts.size < 2

  rtype = parts[0].to_s.strip.upcase
  rval  = parts[1].to_s.strip.downcase

  case rtype
  when 'RULE-SET'
    rval.match?(/^(private|lan|local|direct_ip|private_ip|private_domain|lan_ip|lan_domain)/)
  when 'GEOIP', 'GEOSITE'
    rval == 'private' || rval == 'lan'
  when 'IP-CIDR', 'IP-CIDR6'
    rval.start_with?('127.', '10.', '172.16.', '192.168.', '169.254.', '100.64.', '224.', '::1', 'fc00:', 'fd00:', 'fe80:')
  when 'DOMAIN-SUFFIX', 'DOMAIN'
    %w[lan local localhost localdomain home.arpa].include?(rval)
  else
    false
  end
end

cmd = ARGV[0]

case cmd
when 'discover'
  yaml_path = ARGV[1]
  exit 1 unless yaml_path && File.exist?(yaml_path)
  data = load_yaml(yaml_path)
  exit 0 unless data.is_a?(Hash)

  seen = {}
  collect_all_proxies(yaml_path, data).each do |p|
    next unless p.is_a?(Hash)
    srv = p['server'].to_s.strip.downcase
    name = p['name'].to_s.strip.tr("|\t\r\n", ' ')
    ptype = p['type'].to_s.strip
    next if name.empty? || srv.empty? || srv.include?(':') || srv.match?(/^\d+\.\d+\.\d+\.\d+$/)
    next unless srv.include?('.')
    dedup_key = "#{name}|#{srv}"
    next if seen[dedup_key]
    seen[dedup_key] = true
    puts "#{name}|#{srv}|#{ptype}"
  end

when 'inspect_smart'
  yaml_path = ARGV[1]
  exit 1 unless yaml_path && File.exist?(yaml_path)
  data = load_yaml(yaml_path)
  exit 0 unless data.is_a?(Hash) && data['proxy-groups'].is_a?(Array)

  data['proxy-groups'].each do |g|
    next unless g.is_a?(Hash) && g['type'].to_s.downcase == 'smart'
    fields = [
      g['name'].to_s.tr("\t\r\n", ' '),
      g['strategy'].to_s.tr("\t\r\n", ' '),
      g['uselightgbm'].nil? ? '' : g['uselightgbm'].to_s,
      g['collectdata'].nil? ? '' : g['collectdata'].to_s,
      g['prefer-asn'].nil? ? '' : g['prefer-asn'].to_s,
      g['tolerance'].to_s.tr("\t\r\n", ' '),
      g['policy-priority'].to_s.tr("\t\r\n", ' '),
      g['filter'].to_s.tr("\t\r\n", ' ')
    ]
    puts fields.join("\t")
  end

when 'patch'
  yaml_path       = ARGV[1]
  opt_v4          = ARGV[2].to_s.strip
  opt_v6          = ARGV[3].to_s.strip
  sync_hosts      = ARGV[4].to_s == '1'
  hosts_file      = ARGV[5]
  smart_file      = ARGV[6]
  auto_rules_file = ARGV[7]
  match_cfg_str   = ARGV[8].to_s.strip # format: "enable|target|auto_direct"

  unless yaml_path && File.exist?(yaml_path)
    warn "YAML not found: #{yaml_path}"
    exit 1
  end

  data = load_yaml(yaml_path)
  unless data.is_a?(Hash)
    warn "Invalid YAML root in #{yaml_path}"
    exit 1
  end

  managed = load_managed_state
  prev_hosts      = managed['hosts']
  prev_fake       = managed['fake_ip_domains']
  prev_auto_rules = managed['auto_rules']

  host_domains = read_lower_lines(hosts_file)

  ips = []
  ips << opt_v4 unless opt_v4.empty?
  ips << opt_v6 unless opt_v6.empty?

  # Build valid targets set from current subscription (prevents reload failure on subscription switch)
  valid_targets = { 'DIRECT' => true, 'REJECT' => true, 'REJECT-DROP' => true, 'PASS' => true, 'GLOBAL' => true }
  if data['proxy-groups'].is_a?(Array)
    data['proxy-groups'].each do |g|
      next unless g.is_a?(Hash)
      gn = g['name'].to_s.strip
      valid_targets[gn] = true unless gn.empty?
    end
  end
  collect_all_proxies(yaml_path, data).each do |p|
    next unless p.is_a?(Hash)
    pn = p['name'].to_s.strip
    valid_targets[pn] = true unless pn.empty?
  end

  # 1. Patch hosts & dns.use-hosts ONLY for Clash CF proxy node domains
  data['dns'] = {} unless data['dns'].is_a?(Hash)
  data['hosts'] = {} unless data['hosts'].is_a?(Hash)

  prev_hosts.each { |h| data['hosts'].delete(h) }

  new_managed_hosts = []
  if sync_hosts && !ips.empty? && !host_domains.empty?
    data['dns']['use-hosts'] = true
    host_domains.each do |dom|
      data['hosts'][dom] = (ips.size == 1) ? ips[0].dup : ips.map(&:dup)
      new_managed_hosts << dom
    end
  end

  # 2. Clean legacy cf_* entries & manage auto_rules + MATCH-Guard dynamic providers
  data['rule-providers'] = {} unless data['rule-providers'].is_a?(Hash)
  data['rules'] = [] unless data['rules'].is_a?(Array)

  %w[cf_optimal_direct cf_match_proxy cf_match_proxy_ip cf_match_direct].each do |legacy_rp|
    data['rule-providers'].delete(legacy_rp)
  end
  data['rules'].reject! do |r|
    rs = r.to_s.strip
    rs == 'RULE-SET,cf_optimal_direct,DIRECT' ||
      rs.start_with?('RULE-SET,cf_match_proxy,') ||
      rs.start_with?('RULE-SET,cf_match_proxy_ip,') ||
      rs.start_with?('RULE-SET,cf_match_direct,') ||
      rs.start_with?('RULE-SET,mt_match_proxy,') ||
      rs.start_with?('RULE-SET,mt_match_proxy_ip,') ||
      rs.start_with?('RULE-SET,mt_match_direct,')
  end
  prev_auto_rules.each { |old_r| data['rules'].reject! { |r| r.to_s.strip == old_r } }

  # Also clean legacy fake-ip-filter entries if present from earlier versions
  if data['dns']['fake-ip-filter'].is_a?(Array)
    data['dns']['fake-ip-filter'].reject! { |x| x.to_s.strip == 'RULE-SET,cf_optimal_direct,real-ip' }
    prev_fake.each { |d| data['dns']['fake-ip-filter'].reject! { |x| x.to_s.strip.downcase == d } }
  end

  # Insert custom automated rules right after leading private/LAN rules (works for RULE-SET/GEOIP/GEOSITE/IP-CIDR)
  insert_idx = 0
  data['rules'].each_with_index do |r, idx|
    break if idx >= 25
    insert_idx = idx + 1 if private_or_lan_rule?(r)
  end

  new_managed_auto_rules = []
  skipped_auto_rules = 0
  read_lines(auto_rules_file).each do |line|
    parts = line.split("\t", -1)
    next if parts.size < 3
    rtype  = parts[0].to_s.strip.upcase
    rval   = parts[1].to_s.strip
    target = parts[2].to_s.strip
    nores  = parts[3].to_s.strip == '1'
    next if rtype.empty? || rval.empty? || target.empty?

    unless valid_targets[target]
      skipped_auto_rules += 1
      next
    end

    rule_str = "#{rtype},#{rval},#{target}"
    if nores && (rtype == 'IP-CIDR' || rtype == 'IP-CIDR6' || rtype == 'GEOIP')
      rule_str += ',no-resolve'
    end
    next if new_managed_auto_rules.include?(rule_str)
    data['rules'].reject! { |r| r.to_s.strip == rule_str }
    data['rules'].insert(insert_idx, rule_str)
    insert_idx += 1
    new_managed_auto_rules << rule_str
  end

  # Mount dynamic MATCH-Guard rule-providers right BEFORE final MATCH rule
  # Plus loopback-only probe listener pinned to `proxy: <mg_target>` so blacklist-mode (MATCH,DIRECT) subscriptions work
  mg_parts       = match_cfg_str.split('|', -1)
  mg_enable      = mg_parts[0].to_s == '1'
  mg_req_target  = mg_parts[1].to_s.strip
  mg_auto_direct = mg_parts[2].to_s == '1'
  mg_target      = mg_enable ? resolve_proxy_target(data, mg_req_target) : ''

  # Always remove our previous (and legacy) probe listener first
  if data['listeners'].is_a?(Array)
    data['listeners'].reject! { |l| l.is_a?(Hash) && (l['name'].to_s == PROBE_LISTENER_NAME || l['name'].to_s == 'cf-match-probe') }
  end

  if mg_enable && !mg_target.empty?
    data['rule-providers']['mt_match_proxy'] = {
      'type' => 'file',
      'behavior' => 'domain',
      'format' => 'yaml',
      'path' => './rule_provider/mt_match_proxy.yaml'
    }
    data['rule-providers']['mt_match_proxy_ip'] = {
      'type' => 'file',
      'behavior' => 'ipcidr',
      'format' => 'yaml',
      'path' => './rule_provider/mt_match_proxy_ip.yaml'
    }
    if mg_auto_direct
      data['rule-providers']['mt_match_direct'] = {
        'type' => 'file',
        'behavior' => 'domain',
        'format' => 'yaml',
        'path' => './rule_provider/mt_match_direct.yaml'
      }
    else
      data['rule-providers'].delete('mt_match_direct')
    end

    match_idx = data['rules'].rindex { |r| r.to_s.strip.upcase.start_with?('MATCH,') }
    pos = match_idx || data['rules'].size
    mg_rules = [
      "RULE-SET,mt_match_proxy,#{mg_target}",
      "RULE-SET,mt_match_proxy_ip,#{mg_target},no-resolve"
    ]
    mg_rules << 'RULE-SET,mt_match_direct,DIRECT' if mg_auto_direct
    mg_rules.each do |mr|
      data['rules'].insert(pos, mr)
      pos += 1
    end

    # Mount loopback-only HTTP probe listener bound directly to mg_target (bypasses MATCH,DIRECT)
    data['listeners'] = [] unless data['listeners'].is_a?(Array)
    port_in_use = data['listeners'].any? { |l| l.is_a?(Hash) && l['port'].to_i == PROBE_LISTENER_PORT }
    unless port_in_use
      data['listeners'] << {
        'name' => PROBE_LISTENER_NAME.dup,
        'type' => 'http',
        'port' => PROBE_LISTENER_PORT,
        'listen' => '127.0.0.1',
        'proxy' => mg_target.dup
      }
    end
  else
    data['rule-providers'].delete('mt_match_proxy')
    data['rule-providers'].delete('mt_match_proxy_ip')
    data['rule-providers'].delete('mt_match_direct')
    data.delete('listeners') if data['listeners'].is_a?(Array) && data['listeners'].empty?
  end

  # 3. Patch Mihomo Smart proxy-groups
  smart_patched = 0
  smart_specs = []
  read_lines(smart_file).each do |line|
    parts = line.split("\t", -1)
    next if parts.size < 7
    smart_specs << {
      group: parts[0].to_s.strip,
      strategy: parts[1].to_s.strip,
      uselightgbm: parts[2].to_s.strip,
      collectdata: parts[3].to_s.strip,
      prefer_asn: parts[4].to_s.strip,
      tolerance: parts[5].to_s.strip,
      policy_priority: parts[6].to_s.strip,
      cf_boost: parts[7].to_s.strip
    }
  end

  if !smart_specs.empty? && data['proxy-groups'].is_a?(Array)
    global_spec = smart_specs.find { |s| s[:group] == '*' || s[:group].empty? }
    data['proxy-groups'].each do |g|
      next unless g.is_a?(Hash) && g['type'].to_s.downcase == 'smart'
      gname = g['name'].to_s
      spec = smart_specs.find { |s| s[:group] == gname } || global_spec
      next unless spec

      changed_group = false
      if !spec[:strategy].empty? && spec[:strategy] != 'keep'
        g['strategy'] = spec[:strategy].dup
        changed_group = true
      end
      b_lgbm = parse_bool_override(spec[:uselightgbm])
      unless b_lgbm.nil?
        g['uselightgbm'] = b_lgbm
        changed_group = true
      end
      b_collect = parse_bool_override(spec[:collectdata])
      unless b_collect.nil?
        g['collectdata'] = b_collect
        changed_group = true
      end
      b_asn = parse_bool_override(spec[:prefer_asn])
      unless b_asn.nil?
        g['prefer-asn'] = b_asn
        changed_group = true
      end
      if spec[:tolerance].match?(/^\d+$/) && spec[:tolerance].to_i > 0
        g['tolerance'] = spec[:tolerance].to_i
        changed_group = true
      end

      prio_parts = []
      prio_parts << spec[:policy_priority] unless spec[:policy_priority].empty?
      prio_parts << spec[:cf_boost] unless spec[:cf_boost].empty?
      if !prio_parts.empty?
        g['policy-priority'] = prio_parts.join(';')
        changed_group = true
      end

      smart_patched += 1 if changed_group
    end
  end

  save_yaml_atomic(yaml_path, data)
  save_managed_state(new_managed_hosts, new_managed_auto_rules)
  puts "patched cf_node_hosts=#{new_managed_hosts.size} rules=#{new_managed_auto_rules.size} skipped_rules=#{skipped_auto_rules} smart=#{smart_patched} match_guard=#{mg_enable && !mg_target.empty? ? 1 : 0} match_target=#{mg_target}"

else
  warn "Usage: #{$PROGRAM_NAME} {discover <yaml>|inspect_smart <yaml>|patch ...}"
  exit 1
end
