#!/usr/bin/env ruby
# frozen_string_literal: true

require 'yaml'
require 'date'

MANAGED_STATE_FILE = ENV.fetch('MT_MANAGED_STATE_FILE', '/etc/mihomo_tuner/managed_state.yml')
LEGACY_STATE_FILE = '/tmp/mt_oc_managed_state.yml'
PROBE_LISTENER_NAME = 'mt-match-probe'
PROBE_LISTENER_PORT = 17899
BUILTIN_POLICIES = %w[DIRECT REJECT REJECT-DROP PASS COMPATIBLE GLOBAL].freeze

def load_yaml(path)
  if YAML.respond_to?(:safe_load_file)
    YAML.safe_load_file(path, permitted_classes: [Date, Time, Symbol], aliases: true)
  else
    content = File.read(path)
    begin
      YAML.safe_load(content, permitted_classes: [Date, Time, Symbol], aliases: true)
    rescue ArgumentError
      YAML.safe_load(content, [Date, Time, Symbol], [], true)
    end
  end
end

def ensure_parent_dir(path)
  dir = File.dirname(path)
  return if dir.empty? || dir == '.' || Dir.exist?(dir)
  cur = dir.start_with?('/') ? '' : '.'
  dir.split('/').each do |part|
    next if part.empty?
    cur = cur.empty? ? "/#{part}" : "#{cur}/#{part}"
    Dir.mkdir(cur) unless Dir.exist?(cur)
  end
rescue StandardError
  nil
end

def deep_dup(obj)
  case obj
  when Hash
    obj.each_with_object({}) { |(k, v), h| h[deep_dup(k)] = deep_dup(v) }
  when Array
    obj.map { |v| deep_dup(v) }
  when String
    obj.dup
  else
    obj
  end
end

def save_yaml_atomic(path, data)
  ensure_parent_dir(path)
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
  default = { 'hosts' => [], 'fake_ip_domains' => [], 'auto_rules' => [], 'shelved_groups' => {} }
  src = if File.exist?(MANAGED_STATE_FILE)
          MANAGED_STATE_FILE
        elsif !ENV.key?('MT_MANAGED_STATE_FILE') && File.exist?(LEGACY_STATE_FILE)
          LEGACY_STATE_FILE
        end
  return default unless src
  st = load_yaml(src)
  return default unless st.is_a?(Hash)
  {
    'hosts' => Array(st['hosts']),
    'fake_ip_domains' => Array(st['fake_ip_domains']),
    'auto_rules' => Array(st['auto_rules']),
    'shelved_groups' => st['shelved_groups'].is_a?(Hash) ? st['shelved_groups'] : {}
  }
rescue StandardError
  { 'hosts' => [], 'fake_ip_domains' => [], 'auto_rules' => [], 'shelved_groups' => {} }
end

def save_managed_state(hosts, shelved_groups = {})
  st = {
    'hosts' => hosts.uniq,
    'fake_ip_domains' => [],
    'auto_rules' => [],
    'shelved_groups' => deep_dup(shelved_groups || {})
  }
  save_yaml_atomic(MANAGED_STATE_FILE, st)
rescue StandardError
  nil
end

# Split a Mihomo rule by top-level commas (respecting nested parentheses in AND/OR/NOT)
def split_rule_top_level(rule_str)
  parts = []
  cur = +''
  depth = 0
  rule_str.to_s.each_char do |ch|
    if ch == '('
      depth += 1
      cur << ch
    elsif ch == ')'
      depth -= 1 if depth > 0
      cur << ch
    elsif ch == ',' && depth == 0
      parts << cur.strip
      cur = +''
    else
      cur << ch
    end
  end
  parts << cur.strip
  parts
end

# Return [rule_type_upcase, target_policy] or [rule_type_upcase, nil]
def extract_rule_target(rule_str)
  parts = split_rule_top_level(rule_str)
  return ['', nil] if parts.size < 2
  rtype = parts[0].to_s.upcase
  return [rtype, nil] if rtype == 'SUB-RULE'
  return [rtype, parts[1].to_s.strip] if rtype == 'MATCH'

  # Trim trailing Mihomo rule flags (no-resolve, src) after the target policy
  tail = parts.dup
  while tail.size > 3 && %w[no-resolve src].include?(tail[-1].to_s.downcase)
    tail.pop
  end
  return [rtype, nil] if tail.size < 3
  [rtype, tail[-1].to_s.strip]
end

def group_has_dynamic_sources?(g)
  return false unless g.is_a?(Hash)
  return true if g['use'].is_a?(Array) && !g['use'].empty?
  return true if g['include-all'] == true
  return true if g['include-all-proxies'] == true
  return true if g['include-all-providers'] == true
  false
end

def compute_protected_groups(data, mg_enable, mg_req_target)
  prot = {}
  BUILTIN_POLICIES.each { |p| prot[p] = '内置策略' }

  rules = data['rules'].is_a?(Array) ? data['rules'] : []
  match_rule = rules.reverse.find { |r| r.to_s.strip.upcase.start_with?('MATCH,') }
  if match_rule
    _, mtarget = extract_rule_target(match_rule)
    prot[mtarget] ||= 'MATCH 兜底策略组' if mtarget && !mtarget.empty?
  end

  if mg_enable
    mg_target = resolve_proxy_target(data, mg_req_target)
    prot[mg_target] ||= '漏网优化代理目标' if mg_target && !mg_target.empty?
  end

  if data['listeners'].is_a?(Array)
    data['listeners'].each do |l|
      next unless l.is_a?(Hash)
      lname = l['name'].to_s
      next if lname == PROBE_LISTENER_NAME || lname == 'cf-match-probe'
      lproxy = l['proxy'].to_s.strip
      prot[lproxy] ||= "监听端口 #{lname} 绑定目标" unless lproxy.empty?
    end
  end

  groups = data['proxy-groups'].is_a?(Array) ? data['proxy-groups'] : []
  if groups.size <= 1 && groups[0].is_a?(Hash)
    only_name = groups[0]['name'].to_s.strip
    prot[only_name] ||= '唯一剩余策略组' unless only_name.empty?
  end

  groups.each do |parent|
    next unless parent.is_a?(Hash)
    next if group_has_dynamic_sources?(parent)
    plist = parent['proxies'].is_a?(Array) ? parent['proxies'].map { |x| x.to_s.strip }.reject(&:empty?).uniq : []
    if plist.size == 1
      sole = plist[0]
      prot[sole] ||= "被「#{parent['name']}」唯一依赖"
    end
  end

  prot
end

def insert_rules_restored(rule_arr, saved_entries)
  return unless rule_arr.is_a?(Array) && saved_entries.is_a?(Array)
  sorted = saved_entries.select { |e| e.is_a?(Hash) && !e['rule'].to_s.empty? }
                        .sort_by { |e| e['index'].to_i }
  sorted.each do |entry|
    rstr = entry['rule'].to_s
    next if rule_arr.include?(rstr)

    match_idx = rule_arr.rindex { |r| r.to_s.strip.upcase.start_with?('MATCH,') } || rule_arr.size
    after = entry['after_rule'].to_s
    pos = if after.empty?
            0
          elsif (aidx = rule_arr.index(after))
            [aidx + 1, match_idx].min
          else
            [entry['index'].to_i, match_idx].min
          end
    pos = 0 if pos < 0
    rule_arr.insert(pos, rstr.dup)
  end
end

def restore_shelved_group_def(data, gname, snap)
  return unless snap.is_a?(Hash) && snap['group'].is_a?(Hash)
  data['proxy-groups'] = [] unless data['proxy-groups'].is_a?(Array)
  return if data['proxy-groups'].any? { |g| g.is_a?(Hash) && g['name'].to_s == gname }
  idx = snap['index'].to_i
  idx = 0 if idx < 0
  idx = data['proxy-groups'].size if idx > data['proxy-groups'].size
  data['proxy-groups'].insert(idx, deep_dup(snap['group']))
end

def restore_shelved_group_refs(data, gname, snap)
  return unless snap.is_a?(Hash)
  data['proxy-groups'] = [] unless data['proxy-groups'].is_a?(Array)
  data['rules'] = [] unless data['rules'].is_a?(Array)

  Array(snap['parent_refs']).each do |pref|
    next unless pref.is_a?(Hash)
    pname = pref['parent'].to_s
    parent = data['proxy-groups'].find { |g| g.is_a?(Hash) && g['name'].to_s == pname }
    next unless parent && parent['proxies'].is_a?(Array)
    next if parent['proxies'].include?(gname)
    pidx = pref['index'].to_i
    pidx = 0 if pidx < 0
    pidx = parent['proxies'].size if pidx > parent['proxies'].size
    parent['proxies'].insert(pidx, gname.dup)
  end

  insert_rules_restored(data['rules'], snap['rules'])

  if snap['sub_rules'].is_a?(Hash) && data['sub-rules'].is_a?(Hash)
    snap['sub_rules'].each do |sub_name, entries|
      insert_rules_restored(data['sub-rules'][sub_name], entries) if data['sub-rules'][sub_name].is_a?(Array)
    end
  end
end

def shelve_group(data, gname)
  groups = data['proxy-groups']
  return nil unless groups.is_a?(Array)
  g_idx = groups.index { |g| g.is_a?(Hash) && g['name'].to_s == gname }
  return nil unless g_idx

  g_obj = deep_dup(groups.delete_at(g_idx))

  parent_refs = []
  groups.each do |parent|
    next unless parent.is_a?(Hash) && parent['proxies'].is_a?(Array)
    pidx = parent['proxies'].index(gname)
    next unless pidx
    parent_refs << { 'parent' => parent['name'].to_s.dup, 'index' => pidx }
    parent['proxies'].reject! { |x| x.to_s == gname }
  end

  shelved_rules = []
  if data['rules'].is_a?(Array)
    kept_rules = []
    orig_rules = data['rules']
    orig_rules.each_with_index do |r, idx|
      rtype, target = extract_rule_target(r)
      if rtype != 'MATCH' && target == gname
        after = idx > 0 ? orig_rules[idx - 1].to_s.dup : ''
        shelved_rules << { 'rule' => r.to_s.dup, 'index' => idx, 'after_rule' => after }
      else
        kept_rules << r
      end
    end
    data['rules'] = kept_rules
  end

  shelved_sub = {}
  if data['sub-rules'].is_a?(Hash)
    data['sub-rules'].each do |sub_name, sarr|
      next unless sarr.is_a?(Array)
      kept_sub = []
      removed_sub = []
      sarr.each_with_index do |r, idx|
        rtype, target = extract_rule_target(r)
        if rtype != 'MATCH' && target == gname
          after = idx > 0 ? sarr[idx - 1].to_s.dup : ''
          removed_sub << { 'rule' => r.to_s.dup, 'index' => idx, 'after_rule' => after }
        else
          kept_sub << r
        end
      end
      unless removed_sub.empty?
        data['sub-rules'][sub_name] = kept_sub
        shelved_sub[sub_name.to_s.dup] = removed_sub
      end
    end
  end

  {
    'index' => g_idx,
    'group' => g_obj,
    'rules' => shelved_rules,
    'sub_rules' => shelved_sub,
    'parent_refs' => parent_refs
  }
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

def collect_smart_rows(data)
  rows = []
  return rows unless data.is_a?(Hash) && data['proxy-groups'].is_a?(Array)

  data['proxy-groups'].each do |g|
    next unless g.is_a?(Hash) && g['type'].to_s.downcase == 'smart'
    rows << [
      g['name'].to_s.tr("\t\r\n", ' '),
      g['strategy'].to_s.tr("\t\r\n", ' '),
      g['uselightgbm'].nil? ? '' : g['uselightgbm'].to_s,
      g['collectdata'].nil? ? '' : g['collectdata'].to_s,
      g['prefer-asn'].nil? ? '' : g['prefer-asn'].to_s,
      g['tolerance'].to_s.tr("\t\r\n", ' '),
      g['policy-priority'].to_s.tr("\t\r\n", ' '),
      g['filter'].to_s.tr("\t\r\n", ' ')
    ]
  end
  rows
end

def collect_group_rows(data, match_cfg_str)
  rows = []
  return rows unless data.is_a?(Hash)

  mg_parts      = match_cfg_str.to_s.strip.split('|', -1)
  mg_enable     = mg_parts[0].to_s == '1'
  mg_req_target = mg_parts[1].to_s.strip

  managed   = load_managed_state
  shelved   = managed['shelved_groups']
  protected = compute_protected_groups(data, mg_enable, mg_req_target)

  rule_counts = Hash.new(0)
  rule_previews = Hash.new { |h, k| h[k] = [] }
  collect_rule_stat = lambda do |r|
    rs = r.to_s.strip
    return if rs.start_with?('RULE-SET,mt_match_')
    rtype, target = extract_rule_target(rs)
    return if rtype == 'MATCH' || target.nil? || target.empty?
    rule_counts[target] += 1
    if rule_previews[target].size < 3
      parts = split_rule_top_level(rs)
      short = parts.size >= 2 ? "#{parts[0]},#{parts[1]}" : rs
      rule_previews[target] << short.tr("\t\r\n|", ' ')
    end
  end

  Array(data['rules']).each { |r| collect_rule_stat.call(r) }
  if data['sub-rules'].is_a?(Hash)
    data['sub-rules'].each_value do |sarr|
      Array(sarr).each { |r| collect_rule_stat.call(r) }
    end
  end

  parent_counts = Hash.new(0)
  active_groups = Array(data['proxy-groups']).select { |g| g.is_a?(Hash) && !g['name'].to_s.strip.empty? }
  active_groups.each do |g|
    Array(g['proxies']).each do |p|
      ps = p.to_s.strip
      parent_counts[ps] += 1 unless ps.empty?
    end
  end

  seen = {}
  active_groups.each do |g|
    gname = g['name'].to_s.strip
    seen[gname] = true
    preason = protected[gname].to_s
    rows << [
      gname.tr("\t\r\n", ' '),
      g['type'].to_s.tr("\t\r\n", ' '),
      '0',
      rule_counts[gname].to_s,
      parent_counts[gname].to_s,
      preason.empty? ? '0' : '1',
      preason.tr("\t\r\n", ' '),
      rule_previews[gname].join(' | ')
    ]
  end

  shelved.each do |gname, snap|
    next if seen[gname] || !snap.is_a?(Hash)
    gobj = snap['group'].is_a?(Hash) ? snap['group'] : {}
    s_rules = Array(snap['rules'])
    sub_cnt = 0
    if snap['sub_rules'].is_a?(Hash)
      snap['sub_rules'].each_value { |arr| sub_cnt += Array(arr).size }
    end
    previews = []
    s_rules.first(3).each do |entry|
      rs = entry.is_a?(Hash) ? entry['rule'].to_s : entry.to_s
      parts = split_rule_top_level(rs)
      short = parts.size >= 2 ? "#{parts[0]},#{parts[1]}" : rs
      previews << short.tr("\t\r\n|", ' ') unless short.empty?
    end
    rows << [
      gname.to_s.tr("\t\r\n", ' '),
      gobj['type'].to_s.tr("\t\r\n", ' '),
      '1',
      (s_rules.size + sub_cnt).to_s,
      Array(snap['parent_refs']).size.to_s,
      '0',
      '',
      previews.join(' | ')
    ]
  end

  rows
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
  collect_smart_rows(data).each { |fields| puts fields.join("\t") }

when 'inspect_groups'
  yaml_path = ARGV[1]
  match_cfg_str = ARGV[2].to_s.strip
  exit 1 unless yaml_path && File.exist?(yaml_path)
  data = load_yaml(yaml_path)
  collect_group_rows(data, match_cfg_str).each { |fields| puts fields.join("\t") }

when 'inspect_all'
  yaml_path = ARGV[1]
  match_cfg_str = ARGV[2].to_s.strip
  exit 1 unless yaml_path && File.exist?(yaml_path)
  data = load_yaml(yaml_path)
  collect_smart_rows(data).each { |fields| puts "S\t#{fields.join("\t")}" }
  collect_group_rows(data, match_cfg_str).each { |fields| puts "G\t#{fields.join("\t")}" }

when 'patch'
  yaml_path     = ARGV[1]
  opt_v4        = ARGV[2].to_s.strip
  opt_v6        = ARGV[3].to_s.strip
  sync_hosts    = ARGV[4].to_s == '1'
  hosts_file    = ARGV[5]
  smart_file    = ARGV[6]
  match_cfg_str = ARGV[7].to_s.strip # format: "enable|target|auto_direct"
  disabled_file = ARGV[8]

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
  prev_shelved    = managed['shelved_groups']

  host_domains = read_lower_lines(hosts_file)
  disabled_groups = read_lines(disabled_file).uniq

  ips = []
  ips << opt_v4 unless opt_v4.empty?
  ips << opt_v6 unless opt_v6.empty?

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

  # 2. Clean legacy cf_* & removed auto_rules entries, then manage MATCH-Guard dynamic providers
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

  # Mount dynamic MATCH-Guard rule-providers right BEFORE final MATCH rule
  # Plus loopback-only probe listener pinned to `proxy: <mg_target>` so blacklist-mode (MATCH,DIRECT) subscriptions work
  mg_parts       = match_cfg_str.split('|', -1)
  mg_enable      = mg_parts[0].to_s == '1'
  mg_req_target  = mg_parts[1].to_s.strip
  mg_auto_direct = mg_parts[2].to_s == '1'

  # Always remove our previous (and legacy) probe listener first
  if data['listeners'].is_a?(Array)
    data['listeners'].reject! { |l| l.is_a?(Hash) && (l['name'].to_s == PROBE_LISTENER_NAME || l['name'].to_s == 'cf-match-probe') }
  end

  # 2.5 Temporarily disable / restore proxy-groups (Mode A: shelve group + skip referencing rules, lossless reversible)
  data['proxy-groups'] = [] unless data['proxy-groups'].is_a?(Array)
  new_shelved = {}

  # Restore any previously shelved groups that are no longer disabled (unless already present in a fresh YAML)
  to_restore = []
  prev_shelved.each do |gname, snap|
    already_in_yaml = data['proxy-groups'].any? { |g| g.is_a?(Hash) && g['name'].to_s == gname }
    if already_in_yaml
      # Fresh YAML regenerated by OpenClash already has this group; discard stale snapshot
      next
    end
    if disabled_groups.include?(gname)
      new_shelved[gname] = deep_dup(snap)
    else
      to_restore << [gname, snap]
    end
  end
  to_restore.sort_by! { |(_, snap)| snap.is_a?(Hash) ? snap['index'].to_i : 0 }
  to_restore.each { |gname, snap| restore_shelved_group_def(data, gname, snap) }
  to_restore.each { |gname, snap| restore_shelved_group_refs(data, gname, snap) }

  # Shelve newly requested disabled groups (with safety guards against invalid Mihomo YAML)
  disabled_groups.each do |gname|
    next if new_shelved.key?(gname)
    next unless data['proxy-groups'].any? { |g| g.is_a?(Hash) && g['name'].to_s == gname }
    prot = compute_protected_groups(data, mg_enable, mg_req_target)
    if prot.key?(gname)
      warn "Skip shelving protected proxy-group #{gname}: #{prot[gname]}"
      next
    end
    snap = shelve_group(data, gname)
    new_shelved[gname] = snap if snap
  end

  mg_target = mg_enable ? resolve_proxy_target(data, mg_req_target) : ''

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

  total_shelved_rules = 0
  new_shelved.each_value do |snap|
    next unless snap.is_a?(Hash)
    total_shelved_rules += Array(snap['rules']).size
    if snap['sub_rules'].is_a?(Hash)
      snap['sub_rules'].each_value { |arr| total_shelved_rules += Array(arr).size }
    end
  end

  save_yaml_atomic(yaml_path, data)
  save_managed_state(new_managed_hosts, new_shelved)
  puts "patched cf_node_hosts=#{new_managed_hosts.size} smart=#{smart_patched} match_guard=#{mg_enable && !mg_target.empty? ? 1 : 0} match_target=#{mg_target} disabled_groups=#{new_shelved.size} shelved_rules=#{total_shelved_rules}"

else
  warn "Usage: #{$PROGRAM_NAME} {discover <yaml>|inspect_smart <yaml>|inspect_groups <yaml> [match_cfg]|inspect_all <yaml> [match_cfg]|patch ...}"
  exit 1
end
