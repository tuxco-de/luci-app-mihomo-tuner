#!/bin/sh

CONF="mihomo_tuner"
LOGFILE="/var/log/mihomo_tuner.log"
PID_FILE="/var/run/mihomo_tuner.pid"
CHILD_PID_FILE="/var/run/mihomo_tuner_child.pid"
STATE_FILE="/tmp/mihomo_tuner_state"
BIN="/usr/bin/cfst"
IP_FILE="/usr/share/mihomo_tuner/ip.txt"
IPV6_FILE="/usr/share/mihomo_tuner/ipv6.txt"
DEFAULT_SPEED_URL="https://speed.cloudflare.com/__down?bytes=50000000"

mkdir -p /var/log /var/run /tmp/hosts 2>/dev/null

log() {
    local msg="[$(date "+%Y-%m-%d %H:%M:%S")] $1"
    echo "$msg"
    echo "$msg" >> "$LOGFILE"
}

trim_log() {
    [ -f "$LOGFILE" ] || return
    local line_count
    line_count=$(wc -l < "$LOGFILE" 2>/dev/null)
    line_count=${line_count:-0}
    if [ "$line_count" -gt 600 ] 2>/dev/null; then
        tail -n 400 "$LOGFILE" > "${LOGFILE}.tmp" && mv "${LOGFILE}.tmp" "$LOGFILE"
    fi
}

set_state() {
    local phase="$1"
    local detail="$2"
    {
        printf 'phase=%s\n' "$phase"
        printf 'detail=%s\n' "$detail"
        printf 'updated=%s\n' "$(date "+%H:%M:%S")"
    } > "${STATE_FILE}.tmp" 2>/dev/null && mv "${STATE_FILE}.tmp" "$STATE_FILE" 2>/dev/null
}

clear_state() {
    rm -f "$STATE_FILE" "${STATE_FILE}.tmp" 2>/dev/null
}

shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# Run a command as nobody when su & nobody exist; safely fallback otherwise
run_as_nobody() {
    local cmd=""
    local arg
    for arg in "$@"; do
        cmd="${cmd:+$cmd }$(shell_quote "$arg")"
    done
    if command -v su >/dev/null 2>&1 && grep -q '^nobody:' /etc/passwd 2>/dev/null; then
        su -s /bin/sh nobody -c "$cmd"
    else
        "$@"
    fi
}

# Sanitize and strictly validate domain name (prevents hosts/shell injection)
sanitize_domain() {
    local raw="$1"
    local d
    d=$(printf '%s' "$raw" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s|^https://||; s|^http://||; s|/.*$||; s|:[0-9]*$||; s|\.$||')
    [ -z "$d" ] && return 1
    case "$d" in
        *.* ) ;;
        * ) return 1 ;;
    esac
    if printf '%s' "$d" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
        printf '%s' "$d"
        return 0
    fi
    return 1
}

is_valid_ip() {
    local ip="$1"
    [ -z "$ip" ] && return 1
    printf '%s' "$ip" | grep -Eq '^[0-9a-fA-F.:]+$'
}

# Exact Cloudflare official IPv4 & IPv6 CIDR verification (pure POSIX awk)
is_cf_ip() {
    local ip="$1"
    [ -z "$ip" ] && return 1
    case "$ip" in
        *:*)
            local lip
            lip=$(printf '%s' "$ip" | tr 'A-Z' 'a-z')
            case "$lip" in
                2400:cb00:*|2606:4700:*|2803:f800:*|2405:b500:*|2405:8100:*|2a06:98c[0-7]:*|2c0f:f248:*)
                    return 0
                    ;;
            esac
            return 1
            ;;
        *)
            awk -v ip="$ip" 'BEGIN {
                n = split(ip, o, ".")
                if (n != 4) exit 1
                for (i = 1; i <= 4; i++) {
                    if (o[i] !~ /^[0-9]+$/ || o[i] < 0 || o[i] > 255) exit 1
                }
                b1 = o[1]+0; b2 = o[2]+0; b3 = o[3]+0
                if ((b1 == 173 && b2 == 245 && b3 >= 48 && b3 <= 63) ||
                    (b1 == 103 && b2 == 21  && b3 >= 244 && b3 <= 247) ||
                    (b1 == 103 && b2 == 22  && b3 >= 200 && b3 <= 203) ||
                    (b1 == 103 && b2 == 31  && b3 >= 4 && b3 <= 7) ||
                    (b1 == 141 && b2 == 101 && b3 >= 64 && b3 <= 127) ||
                    (b1 == 108 && b2 == 162 && b3 >= 192 && b3 <= 255) ||
                    (b1 == 190 && b2 == 93  && b3 >= 240 && b3 <= 255) ||
                    (b1 == 188 && b2 == 114 && b3 >= 96 && b3 <= 111) ||
                    (b1 == 197 && b2 == 234 && b3 >= 240 && b3 <= 243) ||
                    (b1 == 198 && b2 == 41  && b3 >= 128 && b3 <= 255) ||
                    (b1 == 162 && b2 >= 158 && b2 <= 159) ||
                    (b1 == 104 && b2 >= 16  && b2 <= 31) ||
                    (b1 == 172 && b2 >= 64  && b2 <= 71) ||
                    (b1 == 131 && b2 == 0   && b3 >= 72 && b3 <= 75)) {
                    exit 0
                }
                exit 1
            }'
            return $?
            ;;
    esac
}

# Match an IP against a CIDR or exact IP (pure POSIX awk for IPv4, prefix match for IPv6)
ip_matches_cidr() {
    local ip="$1"
    local cidr="$2"
    [ -z "$ip" ] || [ -z "$cidr" ] && return 1

    case "$cidr" in
        *:*)
            case "$ip" in
                *:*) ;;
                *) return 1 ;;
            esac
            local net_prefix
            net_prefix=$(printf '%s' "$cidr" | tr 'A-Z' 'a-z' | sed 's|/.*||; s|::$|:|')
            local lip
            lip=$(printf '%s' "$ip" | tr 'A-Z' 'a-z')
            case "$lip" in
                "${net_prefix}"*) return 0 ;;
                *) return 1 ;;
            esac
            ;;
        *)
            case "$ip" in
                *:*) return 1 ;;
            esac
            awk -v ip="$ip" -v cidr="$cidr" 'BEGIN {
                split(cidr, parts, "/")
                net = parts[1]
                bits = (parts[2] == "" ? 32 : parts[2] + 0)
                if (bits < 0 || bits > 32) exit 1
                if (split(ip, a, ".") != 4 || split(net, b, ".") != 4) exit 1
                ip_val = ((a[1]*256 + a[2])*256 + a[3])*256 + a[4]
                net_val = ((b[1]*256 + b[2])*256 + b[3])*256 + b[4]
                div = 1
                for (i = 0; i < 32 - bits; i++) div *= 2
                if (int(ip_val / div) == int(net_val / div)) exit 0
                exit 1
            }'
            return $?
            ;;
    esac
}

# Parse nslookup output compatibly across BusyBox (Address 1:) and OpenWrt/bind (Address:)
resolve_public_ips() {
    local dom="$1"
    local dns_server="${2:-223.5.5.5}"
    nslookup "$dom" "$dns_server" 2>/dev/null | awk -v srv="$dns_server" '
        /^Name:/ { in_ans = 1; next }
        in_ans && /^Address/ {
            sub(/^Address[[:space:]]*[0-9]*:[[:space:]]*/, "")
            ip = $1
            sub(/[#].*$/, "", ip)
            if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) sub(/:[0-9]+$/, "", ip)
            if (ip != "" && ip != srv && ip ~ /^[0-9a-fA-F.:]+$/) {
                print ip
            }
        }
    '
}

get_ip_info() {
    local ip="$1"
    is_valid_ip "$ip" || return

    local ping_out=""
    case "$ip" in
        *:*)
            if command -v ping6 >/dev/null 2>&1; then
                ping_out=$(ping6 -c 3 -W 1 "$ip" 2>/dev/null)
            else
                ping_out=$(ping -6 -c 3 -W 1 "$ip" 2>/dev/null || ping -c 3 -W 1 "$ip" 2>/dev/null)
            fi
            ;;
        *)
            ping_out=$(ping -c 3 -W 1 "$ip" 2>/dev/null)
            ;;
    esac

    # Accurately extract avg latency from both BusyBox (min/avg/max = a/b/c) and iputils (min/avg/max/mdev = a/b/c/d)
    local lat
    lat=$(printf '%s\n' "$ping_out" | awk -F'=' '/min\/avg\/max/ {
        gsub(/^[[:space:]]+/, "", $2)
        split($2, a, "/")
        if (a[2] + 0 > 0) printf "%.1f ms", a[2] + 0
    }')
    [ -z "$lat" ] && lat="超时"

    local trace=""
    local url=""
    case "$ip" in
        *:*) url="http://[${ip}]/cdn-cgi/trace" ;;
        *)   url="http://${ip}/cdn-cgi/trace" ;;
    esac
    trace=$(run_as_nobody curl -g -s -m 2 -H "Host: www.cloudflare.com" "$url" 2>/dev/null)

    local colo loc
    colo=$(printf '%s\n' "$trace" | awk -F= '/^colo=/{gsub(/\r/,"",$2); print $2; exit}')
    loc=$(printf '%s\n' "$trace" | awk -F= '/^loc=/{gsub(/\r/,"",$2); print $2; exit}')
    [ -z "$colo" ] && colo="N/A"
    [ -z "$loc" ] && loc="CF"
    echo "$colo|$loc|$lat"
}

apply_dns() {
    local opt_v4="$1"
    local opt_v6="$2"
    shift 2
    local domains="$*"

    # 1. Update /etc/hosts in-place (preserves Inode for OpenWrt ujail compatibility)
    local tmp_hosts="/tmp/hosts_new.$$"
    if [ -f /etc/hosts ]; then
        sed -e '/# BEGIN MT_CF_OPTIMAL/,/# END MT_CF_OPTIMAL/d' -e '/# BEGIN CF_OPTIMAL/,/# END CF_OPTIMAL/d' /etc/hosts > "$tmp_hosts" 2>/dev/null
    else
        : > "$tmp_hosts"
    fi

    # Ensure trailing newline before appending CF block
    if [ -s "$tmp_hosts" ] && [ "$(tail -c 1 "$tmp_hosts" | wc -l)" -eq 0 ]; then
        printf '\n' >> "$tmp_hosts"
    fi

    if [ -n "$domains" ] && { [ -n "$opt_v4" ] || [ -n "$opt_v6" ]; }; then
        echo "# BEGIN MT_CF_OPTIMAL" >> "$tmp_hosts"
        for dom in $domains; do
            [ -n "$opt_v4" ] && echo "${opt_v4} ${dom}" >> "$tmp_hosts"
            [ -n "$opt_v6" ] && echo "${opt_v6} ${dom}" >> "$tmp_hosts"
        done
        echo "# END MT_CF_OPTIMAL" >> "$tmp_hosts"
    fi
    cat "$tmp_hosts" > /etc/hosts
    rm -f "$tmp_hosts"

    # 2. Write /tmp/hosts/mt_cf_optimal (dnsmasq addn-hosts dynamic directory)
    mkdir -p /tmp/hosts
    rm -f /tmp/hosts/cf_optimal
    local tmp_opt="/tmp/hosts/mt_cf_optimal"
    local tmp_opt_new="/tmp/hosts/.mt_cf_optimal.$$"
    if [ -n "$domains" ] && { [ -n "$opt_v4" ] || [ -n "$opt_v6" ]; }; then
        : > "$tmp_opt_new"
        for dom in $domains; do
            [ -n "$opt_v4" ] && echo "${opt_v4} ${dom}" >> "$tmp_opt_new"
            [ -n "$opt_v6" ] && echo "${opt_v6} ${dom}" >> "$tmp_opt_new"
        done
        mv -f "$tmp_opt_new" "$tmp_opt"
    else
        rm -f "$tmp_opt" "$tmp_opt_new"
    fi

    # 3. Hot reload dnsmasq via SIGHUP
    killall -SIGHUP dnsmasq 2>/dev/null || true
}

# Collect unique, sanitized Cloudflare proxy node domains discovered from OpenClash YAML
collect_cf_proxy_domains() {
    local force_refresh="${1:-0}"
    local runtime_yaml
    runtime_yaml=$(get_openclash_runtime_yaml) || return 0
    discover_oc_cf_proxies "$runtime_yaml" "$force_refresh"

    local result=""
    local seen=" "
    if [ -f "$OC_PROXY_CACHE" ]; then
        local psrv clean
        for psrv in $(awk -F'|' 'NF>=2 && $2!="" {print $2}' "$OC_PROXY_CACHE"); do
            clean=$(sanitize_domain "$psrv") || continue
            case "$seen" in
                *" $clean "*) continue ;;
            esac
            seen="${seen}${clean} "
            result="${result:+$result }$clean"
        done
    fi
    printf '%s' "$result"
}

# Secondary verification: bypass local /etc/hosts pollution by resolving public DNS first
check_domain() {
    local dom
    dom=$(sanitize_domain "$1") || return 1

    # Method 1: Public DNS resolution (fast and immune to local /etc/hosts / Fake-IP)
    local ips first_v4="" first_v6=""
    ips=$(resolve_public_ips "$dom" "223.5.5.5")
    if [ -z "$ips" ]; then
        ips=$(resolve_public_ips "$dom" "119.29.29.29")
    fi

    local ip
    for ip in $ips; do
        if is_cf_ip "$ip"; then
            return 0
        fi
        case "$ip" in
            *:*) [ -z "$first_v6" ] && first_v6="$ip" ;;
            *)   [ -z "$first_v4" ] && first_v4="$ip" ;;
        esac
    done

    # Method 2: HTTP/HTTPS header probe via run_as_nobody + --resolve (bypasses OpenClash transparent proxy & /etc/hosts)
    if [ -n "$first_v4" ]; then
        if run_as_nobody curl -s -I -m 3 --resolve "${dom}:443:${first_v4}" "https://${dom}" 2>&1 | grep -qiE "server:[[:space:]]*cloudflare|cf-ray:|cf-cache-status:"; then
            return 0
        fi
        if run_as_nobody curl -s -I -m 3 --resolve "${dom}:80:${first_v4}" "http://${dom}" 2>&1 | grep -qiE "server:[[:space:]]*cloudflare|cf-ray:|cf-cache-status:"; then
            return 0
        fi
    elif [ -n "$first_v6" ]; then
        if run_as_nobody curl -g -s -I -m 3 --resolve "${dom}:443:[${first_v6}]" "https://${dom}" 2>&1 | grep -qiE "server:[[:space:]]*cloudflare|cf-ray:|cf-cache-status:"; then
            return 0
        fi
        if run_as_nobody curl -g -s -I -m 3 --resolve "${dom}:80:[${first_v6}]" "http://${dom}" 2>&1 | grep -qiE "server:[[:space:]]*cloudflare|cf-ray:|cf-cache-status:"; then
            return 0
        fi
    fi

    return 1
}

# Build merged IP pool including user's priority_ips (strips CRLF & deduplicates)
build_ip_pool() {
    local base_file="$1"
    local is_v6="$2"
    local out_file="$3"
    local priority_ips="$4"

    : > "$out_file"
    if [ -n "$priority_ips" ]; then
        local net
        for net in $priority_ips; do
            case "$net" in
                *:*)
                    [ "$is_v6" = "1" ] && printf '%s\n' "$net" >> "$out_file"
                    ;;
                *)
                    if [ "$is_v6" = "0" ] && printf '%s' "$net" | grep -Eq '^[0-9.]+(/[0-9]+)?$'; then
                        printf '%s\n' "$net" >> "$out_file"
                    fi
                    ;;
            esac
        done
    fi

    if [ -f "$base_file" ]; then
        tr -d '\r' < "$base_file" | awk 'NF && $1 !~ /^#/' >> "$out_file"
    fi

    awk '!seen[$0]++' "$out_file" > "${out_file}.dedup" && mv "${out_file}.dedup" "$out_file"
    chmod 644 "$out_file" 2>/dev/null
}

run_speedtest_engine() {
    local ip_file="$1"
    local res_csv="$2"
    local label="$3"
    local count="${4:-10}"
    local max_delay="${5:-300}"
    local speed_url="${6:-$DEFAULT_SPEED_URL}"
    local tmp_log="/tmp/cfst_${label}.log"

    # Validate numeric & URL parameters
    printf '%s' "$count" | grep -Eq '^[0-9]+$' || count=10
    printf '%s' "$max_delay" | grep -Eq '^[0-9]+$' || max_delay=300
    case "$speed_url" in
        http://*|https://*) ;;
        *) speed_url="$DEFAULT_SPEED_URL" ;;
    esac

    rm -f "$res_csv" "$tmp_log"
    touch "$res_csv" "$tmp_log"
    chown nobody:nogroup "$res_csv" "$tmp_log" 2>/dev/null || chown nobody "$res_csv" "$tmp_log" 2>/dev/null || true
    chmod 644 "$res_csv" "$tmp_log" 2>/dev/null || true

    local phase_key="testing_v4"
    [ "$label" = "IPv6" ] && phase_key="testing_v6"
    set_state "$phase_key" "启动 $label 测速引擎 (候选 ${count} 个, 延迟上限 ${max_delay}ms)"

    log "[$label] 正在启动测速引擎 (并发: 100, 候选下载测速: ${count} 个, 探测上限: ${max_delay}ms, 测速源: $speed_url)..."

    run_as_nobody "$BIN" \
        -f "$ip_file" \
        -url "$speed_url" \
        -n 100 \
        -dn "$count" \
        -dt 4 \
        -tl "$max_delay" \
        -tlr 0.05 \
        -p "$count" \
        -o "$res_csv" > "$tmp_log" 2>&1 &

    local cfst_pid=$!
    echo "$cfst_pid" > "$CHILD_PID_FILE"
    local elapsed=0
    local last_logged_prog=""
    local last_log_elapsed=0

    while kill -0 "$cfst_pid" 2>/dev/null; do
        sleep 2
        elapsed=$((elapsed + 2))
        local clean_log
        clean_log=$(tr '\r' '\n' < "$tmp_log" 2>/dev/null)
        local prog
        prog=$(printf '%s\n' "$clean_log" | grep -oE '[0-9]+ / [0-9]+ \[[^]]*\] (可用|Available): [0-9]*' | tail -n 1 | sed 's/\[[^]]*\] //')
        local dl_info
        dl_info=$(printf '%s\n' "$clean_log" | grep -oE '开始下载测速[^)]*\)' | tail -n 1)
        if [ -n "$dl_info" ]; then
            prog="${prog:+$prog }$dl_info"
        fi
        if [ -n "$prog" ]; then
            set_state "$phase_key" "$label 测速中 (${elapsed}s): $prog"
            if [ "$prog" != "$last_logged_prog" ] && [ $((elapsed - last_log_elapsed)) -ge 6 ]; then
                log "[$label] 测速中 (${elapsed}s): $prog"
                last_logged_prog="$prog"
                last_log_elapsed="$elapsed"
            fi
        else
            set_state "$phase_key" "$label TCP 延迟与握手探测中 (${elapsed}s)..."
            if [ $((elapsed - last_log_elapsed)) -ge 10 ]; then
                log "[$label] 正在进行 TCP 延迟与握手探测... (${elapsed}s)"
                last_log_elapsed="$elapsed"
            fi
        fi
    done

    wait "$cfst_pid" 2>/dev/null
    rm -f "$CHILD_PID_FILE"

    # Normalize CRLF in CSV if present
    if [ -f "$res_csv" ]; then
        tr -d '\r' < "$res_csv" > "${res_csv}.clean" && mv "${res_csv}.clean" "$res_csv"
    fi

    local summary
    summary=$(awk -F ',' 'NR>1 && $1!="" {printf "%-18s %-6s %-6s %-6s %-8s %-12s %-6s\n", $1, $2, $3, $4, $5, $6, $7}' "$res_csv" 2>/dev/null)
    if [ -n "$summary" ]; then
        log "[$label] 候选节点测试结果（前 ${count} 个）："
        local header="IP 地址             已发送 已接收 丢包率 平均延迟 下载速度(MB/s) 地区码"
        echo "$header" >> "$LOGFILE"
        echo "$summary" >> "$LOGFILE"
        echo "$header"
        echo "$summary"
    fi
    rm -f "$tmp_log"
}

# Probe a candidate Cloudflare IP against a real user domain to detect Error 1034 (Edge IP Restricted)
# Return codes: 0 = OK, 1 = Error 1034 / Restricted Edge IP, 2 = Connect/TLS failed
verify_edge_ip() {
    local ip="$1"
    local probe_domain="$2"
    [ -z "$probe_domain" ] && return 0
    is_valid_ip "$ip" || return 2

    local resolve_ip="$ip"
    case "$ip" in
        *:*) resolve_ip="[${ip}]" ;;
    esac

    local out code
    out=$(run_as_nobody curl -g -s -m 3 -k --resolve "${probe_domain}:443:${resolve_ip}" -r 0-511 -w "\n__CF_CODE:%{http_code}" "https://${probe_domain}/" 2>/dev/null)
    code=$(printf '%s\n' "$out" | awk -F: '/__CF_CODE:/{print $2; exit}')

    if [ -z "$code" ] || [ "$code" = "000" ]; then
        return 2
    fi
    if [ "$code" = "403" ] && printf '%s' "$out" | grep -qiE "error code:[[:space:]]*1034|Edge IP Restricted|error code:[[:space:]]*1003|error code:[[:space:]]*1000"; then
        return 1
    fi
    return 0
}

# Intelligent optimal IP selection (speed / balance / latency) with real-domain Error 1034 filtering
select_optimal_ip() {
    local csv="$1"
    local label="$2"
    local probe_domain="$3"
    SEL_OPT_IP=""
    SEL_OPT_LAT=""
    SEL_OPT_SPEED=""
    SEL_OPT_COLO=""
    [ -f "$csv" ] || return

    local opt_mode min_speed priority_lock priority_max_lat priority_region priority_ips
    config_get opt_mode config opt_mode "speed"
    config_get min_speed config min_speed 5
    config_get_bool priority_lock config priority_lock 1
    config_get priority_max_lat config priority_max_lat 80
    config_get priority_region config priority_region "AUTO"
    config_get priority_ips config priority_ips "172.64.146.0/24 104.18.0.0/16 104.21.0.0/16 2400:cb00:2049::/48 2606:4700:4700::/48"

    # Build a ranked list of candidates: "ip|lat|spd|colo|tag"
    local ranked_list=""

    case "$opt_mode" in
        speed)
            log "[$label] 正在按【传输速度优先】策略筛选最优 IP (带宽最大者第一)..."
            ranked_list=$(awk -F, '
                NR>1 && $1!="" {
                    loss = $4 + 0; lat = $5 + 0; spd = $6 + 0
                    if (loss <= 0.20 && lat > 0) {
                        printf "%010.2f|%010.2f|%s|%s|%s|%s|speed\n", (100000 - spd), lat, $1, $5, $6, $7
                    }
                }
            ' "$csv" | sort | cut -d'|' -f3-)
            ;;
        balance)
            log "[$label] 正在按【智能均衡模式】筛选最优 IP (带宽门槛: >= ${min_speed} MB/s)..."
            ranked_list=$(awk -F, -v min_s="$min_speed" '
                NR>1 && $1!="" {
                    loss = $4 + 0; lat = $5 + 0; spd = $6 + 0
                    if (loss <= 0.20 && lat > 0) {
                        if (spd >= min_s) {
                            printf "0|%010.2f|%010.2f|%s|%s|%s|%s|matched\n", lat, (100000 - spd), $1, $5, $6, $7
                        } else {
                            printf "1|%010.2f|%010.2f|%s|%s|%s|%s|fallback\n", (100000 - spd), lat, $1, $5, $6, $7
                        }
                    }
                }
            ' "$csv" | sort | cut -d'|' -f4-)
            ;;
        latency|*)
            log "[$label] 正在按【响应延迟优先】策略筛选最优 IP..."
            local locked_list=""
            if [ "$priority_lock" -eq 1 ]; then
                log "[$label] 正在执行【优先锁定】匹配探测 (延迟门槛: <= ${priority_max_lat}ms, 机房策略: $priority_region)..."
                local cand_lines
                cand_lines=$(awk -F, -v max_l="$priority_max_lat" '
                    NR>1 && $1!="" && ($4 + 0) == 0 {
                        lat = $5 + 0
                        if (lat > 0 && lat <= max_l) {
                            printf "%010.2f|%s|%s|%s|%s\n", lat, $1, $5, $6, $7
                        }
                    }
                ' "$csv" | sort | cut -d'|' -f2-)

                if [ -n "$cand_lines" ]; then
                    local c_ip c_lat c_spd c_colo
                    while IFS='|' read -r c_ip c_lat c_spd c_colo; do
                        [ -z "$c_ip" ] && continue

                        if [ -z "$c_colo" ] || [ "$c_colo" = "N/A" ]; then
                            local info real_colo
                            info=$(get_ip_info "$c_ip")
                            real_colo=${info%%|*}
                            [ "$real_colo" != "N/A" ] && [ -n "$real_colo" ] && c_colo="$real_colo"
                        fi

                        local match=0
                        case "$priority_region" in
                            AUTO)
                                case "$c_colo" in
                                    NRT|HND|KIX|SIN|HKG|TPE|ICN|BKK) match=1 ;;
                                    *) match=0 ;;
                                esac
                                ;;
                            NRT)
                                case "$c_colo" in NRT|HND|KIX) match=1 ;; *) match=0 ;; esac
                                ;;
                            SIN)
                                case "$c_colo" in SIN) match=1 ;; *) match=0 ;; esac
                                ;;
                            HKG)
                                case "$c_colo" in HKG) match=1 ;; *) match=0 ;; esac
                                ;;
                            NONE|*)
                                match=1
                                ;;
                        esac

                        if [ "$match" -eq 0 ] && [ -n "$priority_ips" ]; then
                            local p_net
                            for p_net in $priority_ips; do
                                if ip_matches_cidr "$c_ip" "$p_net"; then
                                    match=1
                                    break
                                fi
                            done
                        fi

                        if [ "$match" -eq 1 ]; then
                            locked_list="${locked_list}${c_ip}|${c_lat}|${c_spd}|${c_colo}|locked
"
                        fi
                    done <<EOF
$cand_lines
EOF
                fi
            fi

            local lat_list
            lat_list=$(awk -F, '
                NR>1 && $1!="" {
                    loss = $4 + 0; lat = $5 + 0; spd = $6 + 0
                    if (loss <= 0.20 && lat > 0) {
                        printf "%010.2f|%010.2f|%s|%s|%s|%s|latency\n", lat, (100000 - spd), $1, $5, $6, $7
                    }
                }
            ' "$csv" | sort | cut -d'|' -f3-)

            ranked_list=$(printf '%s\n%s\n' "$locked_list" "$lat_list" | awk -F'|' 'NF>=4 && !seen[$1]++')
            ;;
    esac

    # Append remaining CSV rows as last-resort candidates
    local all_fallback
    all_fallback=$(awk -F, 'NR>1 && $1!="" {print $1 "|" $5 "|" $6 "|" $7 "|fallback_csv"}' "$csv")
    ranked_list=$(printf '%s\n%s\n' "$ranked_list" "$all_fallback" | awk -F'|' 'NF>=4 && !seen[$1]++')

    local chosen_ip="" chosen_lat="" chosen_speed="" chosen_colo="" chosen_tag="" decision_reason=""
    local skipped_1034=0

    if [ -n "$probe_domain" ]; then
        log "[$label] 正在使用实测域名 [$probe_domain] 验证候选节点可用性 (自动过滤 Error 1034 受限节点)..."
    fi

    if [ -n "$ranked_list" ]; then
        local c_ip c_lat c_spd c_colo c_tag
        while IFS='|' read -r c_ip c_lat c_spd c_colo c_tag; do
            c_ip=${c_ip%%[[:space:]]*}
            [ -z "$c_ip" ] && continue

            if [ -n "$probe_domain" ]; then
                verify_edge_ip "$c_ip" "$probe_domain"
                local vrc=$?
                if [ "$vrc" -eq 1 ]; then
                    skipped_1034=$((skipped_1034 + 1))
                    log "[$label] 跳过受限边缘节点 $c_ip (触发 Cloudflare Error 1034 / Edge IP Restricted)"
                    continue
                elif [ "$vrc" -eq 2 ]; then
                    log "[$label] 跳过不可达节点 $c_ip (HTTPS 实测连接超时或握手失败)"
                    continue
                fi
            fi

            chosen_ip="$c_ip"
            chosen_lat="$c_lat"
            chosen_speed="$c_spd"
            chosen_colo="$c_colo"
            chosen_tag="$c_tag"
            break
        done <<EOF
$ranked_list
EOF
    fi

    case "$chosen_tag" in
        speed)
            decision_reason="实测下载带宽最高且通过防 1034 校验 (${chosen_speed} MB/s, 平均延迟: ${chosen_lat}ms)"
            ;;
        matched)
            decision_reason="带宽达标 (>= ${min_speed} MB/s) 且延迟最低 (${chosen_speed} MB/s, 延迟: ${chosen_lat}ms)"
            ;;
        fallback)
            decision_reason="未有节点达到 ${min_speed} MB/s，回退选取可用带宽最大者 (${chosen_speed} MB/s)"
            ;;
        locked)
            decision_reason="命中优先锁定规则 [地区: ${chosen_colo:-N/A}] (延迟: ${chosen_lat}ms, 测速带宽: ${chosen_speed}MB/s)"
            ;;
        latency)
            decision_reason="全局最低延迟可用节点 (延迟: ${chosen_lat}ms, 测速带宽: ${chosen_speed}MB/s)"
            ;;
        *)
            decision_reason="测速候选列表保底可用节点"
            ;;
    esac

    if [ -n "$chosen_ip" ]; then
        [ "$skipped_1034" -gt 0 ] && log "[$label] 已自动规避 ${skipped_1034} 个 Error 1034 受限边缘 IP。"
        log "[$label] 优选决策生效：$chosen_ip [地区: ${chosen_colo:-N/A}] —— 理由: $decision_reason"
    else
        log "[$label] 警告：本次测速候选节点均不可用或全部触发 Error 1034，未选出有效 IP。"
    fi

    SEL_OPT_IP="$chosen_ip"
    SEL_OPT_LAT="$chosen_lat"
    SEL_OPT_SPEED="$chosen_speed"
    SEL_OPT_COLO="$chosen_colo"
}

cleanup_run() {
    if [ -f "$CHILD_PID_FILE" ]; then
        local cpid
        cpid=$(cat "$CHILD_PID_FILE" 2>/dev/null)
        [ -n "$cpid" ] && kill "$cpid" 2>/dev/null || true
        rm -f "$CHILD_PID_FILE"
    fi
    killall cfst 2>/dev/null || true
    release_oc_lock
    rm -f "$PID_FILE" /tmp/cfst_pool_v4.txt /tmp/cfst_pool_v6.txt 2>/dev/null
    clear_state
}

stop_run() {
    local stopped=0
    if [ -f "$PID_FILE" ]; then
        local old_pid
        old_pid=$(cat "$PID_FILE" 2>/dev/null)
        if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
            kill "$old_pid" 2>/dev/null || true
            stopped=1
        fi
        rm -f "$PID_FILE"
    fi
    if [ -f "$CHILD_PID_FILE" ]; then
        local cpid
        cpid=$(cat "$CHILD_PID_FILE" 2>/dev/null)
        [ -n "$cpid" ] && kill "$cpid" 2>/dev/null || true
        rm -f "$CHILD_PID_FILE"
    fi
    if pgrep -x cfst >/dev/null 2>&1; then
        killall cfst 2>/dev/null || true
        stopped=1
    fi
    clear_state
    if [ "$stopped" -eq 1 ]; then
        log "已收到中止指令，正在运行的测速任务已停止。"
    fi
}

run() {
    # Atomic-ish PID lock
    if [ -f "$PID_FILE" ]; then
        local old_pid
        old_pid=$(cat "$PID_FILE" 2>/dev/null)
        if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
            log "提示：已有测速任务正在运行中 (PID: $old_pid)，跳过本次触发。"
            exit 0
        fi
    fi
    echo "$$" > "$PID_FILE"
    trap 'cleanup_run' EXIT INT TERM

    trim_log

    local enabled
    config_load "$CONF"
    config_get_bool enabled config enabled 0
    if [ "$enabled" -ne 1 ]; then
        log "Cloudflare 优选服务未启用，清空规则并退出。"
        apply_dns "" ""
        exit 0
    fi

    if [ ! -x "$BIN" ]; then
        log "错误：找不到可执行的测速引擎 $BIN，请确认 cfst 二进制已安装。"
        exit 1
    fi

    log "======== 启动 Clash CF 代理节点 IP 优选流程 ========"
    set_state "checking" "正在扫描 OpenClash 配置中的 Cloudflare 代理节点..."
    local valid_domains
    valid_domains=$(collect_cf_proxy_domains "1")

    if [ -z "$valid_domains" ]; then
        log "警告：未在 OpenClash 中发现归属 Cloudflare CDN 的代理节点域名，清理旧映射并退出。"
        apply_dns "" ""
        sync_openclash "" "" "" "" "0" "0"
        exit 0
    fi

    log "已识别待加速的 Clash CF 代理节点域名：$valid_domains"
    local probe_dom
    probe_dom=$(printf '%s' "$valid_domains" | awk '{print $1}')

    local test_v6 test_num max_delay speed_url priority_ips
    config_get_bool test_v6 config test_ipv6 0
    config_get test_num config test_num 10
    config_get max_delay config max_delay 300
    config_get speed_url config speed_url "$DEFAULT_SPEED_URL"
    config_get priority_ips config priority_ips ""
    [ -z "$test_num" ] && test_num=10
    [ -z "$max_delay" ] && max_delay=300
    [ -z "$speed_url" ] && speed_url="$DEFAULT_SPEED_URL"

    local pool_v4="/tmp/cfst_pool_v4.txt"
    build_ip_pool "$IP_FILE" "0" "$pool_v4" "$priority_ips"

    local res_v4="/tmp/cfst_res_v4.csv"
    run_speedtest_engine "$pool_v4" "$res_v4" "IPv4" "$test_num" "$max_delay" "$speed_url"

    local opt_v4="" latency_v4="" speed_v4="" colo_v4=""
    if [ -f "$res_v4" ]; then
        select_optimal_ip "$res_v4" "IPv4" "$probe_dom"
        opt_v4="$SEL_OPT_IP"
        latency_v4="$SEL_OPT_LAT"
        speed_v4="$SEL_OPT_SPEED"
        colo_v4="$SEL_OPT_COLO"
    fi

    if [ -n "$opt_v4" ]; then
        local info_v4 ping_lat4
        info_v4=$(get_ip_info "$opt_v4")
        if [ -z "$colo_v4" ] || [ "$colo_v4" = "N/A" ]; then
            colo_v4=$(echo "$info_v4" | cut -d'|' -f1)
        fi
        ping_lat4=$(echo "$info_v4" | cut -d'|' -f3)
        if [ -n "$ping_lat4" ] && [ "$ping_lat4" != "超时" ]; then
            latency_v4="$ping_lat4"
        elif [ -n "$latency_v4" ]; then
            latency_v4="${latency_v4} ms"
        fi
        log "IPv4 优选完成，最优 IP: $opt_v4 [地区: ${colo_v4:-N/A}] (本地延迟: ${latency_v4:-N/A}, 测速带宽: ${speed_v4:-0} MB/s)"
    else
        log "IPv4 测速未产生可用最优 IP。"
    fi

    local opt_v6="" latency_v6="" speed_v6="" colo_v6=""
    if [ "$test_v6" -eq 1 ] && [ -f "$IPV6_FILE" ]; then
        local pool_v6="/tmp/cfst_pool_v6.txt"
        build_ip_pool "$IPV6_FILE" "1" "$pool_v6" "$priority_ips"

        local res_v6="/tmp/cfst_res_v6.csv"
        run_speedtest_engine "$pool_v6" "$res_v6" "IPv6" "$test_num" "$max_delay" "$speed_url"

        if [ -f "$res_v6" ]; then
            select_optimal_ip "$res_v6" "IPv6" "$probe_dom"
            opt_v6="$SEL_OPT_IP"
            latency_v6="$SEL_OPT_LAT"
            speed_v6="$SEL_OPT_SPEED"
            colo_v6="$SEL_OPT_COLO"
        fi

        if [ -n "$opt_v6" ]; then
            local info_v6 ping_lat6
            info_v6=$(get_ip_info "$opt_v6")
            if [ -z "$colo_v6" ] || [ "$colo_v6" = "N/A" ]; then
                colo_v6=$(echo "$info_v6" | cut -d'|' -f1)
            fi
            ping_lat6=$(echo "$info_v6" | cut -d'|' -f3)
            if [ -n "$ping_lat6" ] && [ "$ping_lat6" != "超时" ]; then
                latency_v6="$ping_lat6"
            elif [ -n "$latency_v6" ]; then
                latency_v6="${latency_v6} ms"
            fi
            log "IPv6 优选完成，最优 IP: $opt_v6 [地区: ${colo_v6:-N/A}] (本地延迟: ${latency_v6:-N/A}, 测速带宽: ${speed_v6:-0} MB/s)"
        else
            log "IPv6 测速未产生可用最优 IP。"
        fi
    fi

    if [ -z "$opt_v4" ] && [ -z "$opt_v6" ]; then
        log "错误：未测出任何可用 IP，保留原有配置。"
        exit 1
    fi

    set_state "applying" "正在注入 Hosts 与热重载 Dnsmasq..."
    log "正在向系统 Hosts 注入加速解析规则..."

    local prev_v4 prev_v6
    prev_v4=$(uci get "${CONF}.config.optimal_ip" 2>/dev/null)
    prev_v6=$(uci get "${CONF}.config.optimal_ipv6" 2>/dev/null)

    apply_dns "$opt_v4" "$opt_v6" $valid_domains
    local dom
    for dom in $valid_domains; do
        log "已生效加速: $dom -> IPv4: ${opt_v4:-无} | IPv6: ${opt_v6:-无}"
    done
    log "系统 Hosts 规则注入并重载完成，全屋局域网设备已即时生效！"

    local now
    now=$(date "+%Y-%m-%d %H:%M:%S")
    if [ -n "$opt_v4" ]; then
        uci set "${CONF}.config.optimal_ip=$opt_v4"
        uci set "${CONF}.config.optimal_colo=${colo_v4:-N/A}"
        uci set "${CONF}.config.optimal_latency=${latency_v4}"
        uci set "${CONF}.config.optimal_speed=${speed_v4:+${speed_v4} MB/s}"
    fi
    if [ -n "$opt_v6" ]; then
        uci set "${CONF}.config.optimal_ipv6=$opt_v6"
        uci set "${CONF}.config.optimal_ipv6_colo=${colo_v6:-N/A}"
        uci set "${CONF}.config.optimal_ipv6_latency=${latency_v6}"
        uci set "${CONF}.config.optimal_ipv6_speed=${speed_v6:+${speed_v6} MB/s}"
    fi
    uci set "${CONF}.config.last_run=$now"
    uci commit "$CONF"

    # Sync with OpenClash (CF proxy node hosts + Smart + Auto-Rules + surgical connection cleanup)
    sync_openclash "$prev_v4" "$prev_v6" "$opt_v4" "$opt_v6" "0" "0"

    log "======== 流程结束 ========"
}

# ==========================================================
# OpenClash (Mihomo Meta) Deep Integration
# 1) Sync optimal IP to Mihomo hosts ONLY for Clash CF proxy nodes
# 2) Manage Smart policy overrides, Auto-Rules & MATCH-Guard dynamic rules
# 3) Surgically close stale connections on CF proxy nodes when IP switches
# ==========================================================
OC_RB="/usr/share/mihomo_tuner/mt_openclash.rb"
OC_LUA="/usr/share/mihomo_tuner/mt_openclash.lua"
MG_LUA="/usr/share/mihomo_tuner/mt_match_guard.lua"
CSV_SH="/usr/share/mihomo_tuner/mt_smart_csv.sh"
OC_PROXY_CACHE="/tmp/mt_oc_proxy_nodes"
OC_HOOK_FILE="/etc/openclash/custom/openclash_custom_overwrite.sh"
OC_LOCK_DIR="/var/run/mt_oc_sync.lock.d"
OC_LOCK_HELD=0

acquire_oc_lock() {
    local max_wait="${1:-20}"
    local waited=0
    mkdir -p /var/run 2>/dev/null || true
    while true; do
        if mkdir "$OC_LOCK_DIR" 2>/dev/null; then
            echo "$$" > "${OC_LOCK_DIR}/pid"
            OC_LOCK_HELD=1
            return 0
        fi
        if [ -f "${OC_LOCK_DIR}/pid" ]; then
            local old_pid
            old_pid=$(cat "${OC_LOCK_DIR}/pid" 2>/dev/null)
            if [ -n "$old_pid" ] && ! kill -0 "$old_pid" 2>/dev/null; then
                rm -rf "$OC_LOCK_DIR" 2>/dev/null || true
                continue
            fi
        fi
        [ "$waited" -ge "$max_wait" ] && return 1
        sleep 1
        waited=$((waited + 1))
    done
}

release_oc_lock() {
    if [ "${OC_LOCK_HELD:-0}" -eq 1 ]; then
        OC_LOCK_HELD=0
        rm -rf "$OC_LOCK_DIR" 2>/dev/null || true
    fi
}

get_openclash_runtime_yaml() {
    local running_cfg
    running_cfg=$(ps w 2>/dev/null | awk '/\/clash / && /-f / {for(i=1;i<=NF;i++) if($i=="-f") {print $(i+1); exit}}')
    if [ -n "$running_cfg" ] && [ -f "$running_cfg" ]; then
        printf '%s' "$running_cfg"
        return 0
    fi
    local cfg_path
    cfg_path=$(uci get openclash.config.config_path 2>/dev/null)
    if [ -n "$cfg_path" ]; then
        local base
        base=$(basename "$cfg_path")
        if [ -f "/etc/openclash/$base" ]; then
            printf '%s' "/etc/openclash/$base"
            return 0
        fi
        if [ -f "$cfg_path" ]; then
            printf '%s' "$cfg_path"
            return 0
        fi
    fi
    return 1
}

install_oc_overwrite_hook() {
    [ -f "$OC_HOOK_FILE" ] || return 0
    if grep -q "# BEGIN CF_SPEEDTEST_HOOK" "$OC_HOOK_FILE" 2>/dev/null; then
        sed '/# BEGIN CF_SPEEDTEST_HOOK/,/# END CF_SPEEDTEST_HOOK/d' "$OC_HOOK_FILE" > "${OC_HOOK_FILE}.tmp.$$" \
            && mv "${OC_HOOK_FILE}.tmp.$$" "$OC_HOOK_FILE" && chmod +x "$OC_HOOK_FILE"
    fi
    if grep -q "# BEGIN MIHOMO_TUNER_HOOK" "$OC_HOOK_FILE" 2>/dev/null; then
        return 0
    fi
    awk '
        /^[[:space:]]*exit[[:space:]]+0[[:space:]]*$/ && !inserted {
            print "# BEGIN MIHOMO_TUNER_HOOK"
            print "[ -x /usr/share/mihomo_tuner/mihomo_tuner.sh ] && /usr/share/mihomo_tuner/mihomo_tuner.sh oc_patch \"$CONFIG_FILE\" >/dev/null 2>&1 || true"
            print "# END MIHOMO_TUNER_HOOK"
            inserted=1
        }
        { print }
        END {
            if (!inserted) {
                print "# BEGIN MIHOMO_TUNER_HOOK"
                print "[ -x /usr/share/mihomo_tuner/mihomo_tuner.sh ] && /usr/share/mihomo_tuner/mihomo_tuner.sh oc_patch \"$CONFIG_FILE\" >/dev/null 2>&1 || true"
                print "# END MIHOMO_TUNER_HOOK"
            }
        }
    ' "$OC_HOOK_FILE" > "${OC_HOOK_FILE}.tmp.$$" && mv "${OC_HOOK_FILE}.tmp.$$" "$OC_HOOK_FILE" && chmod +x "$OC_HOOK_FILE"
}

remove_oc_overwrite_hook() {
    [ -f "$OC_HOOK_FILE" ] || return 0
    if grep -qE "# BEGIN (MIHOMO_TUNER_HOOK|CF_SPEEDTEST_HOOK)" "$OC_HOOK_FILE" 2>/dev/null; then
        sed -e '/# BEGIN MIHOMO_TUNER_HOOK/,/# END MIHOMO_TUNER_HOOK/d' -e '/# BEGIN CF_SPEEDTEST_HOOK/,/# END CF_SPEEDTEST_HOOK/d' "$OC_HOOK_FILE" > "${OC_HOOK_FILE}.tmp.$$" \
            && mv "${OC_HOOK_FILE}.tmp.$$" "$OC_HOOK_FILE" && chmod +x "$OC_HOOK_FILE"
    fi
}

# Discover OpenClash proxy nodes whose server domain uses Cloudflare CDN (cached)
discover_oc_cf_proxies() {
    local yaml_path="$1"
    local force_refresh="${2:-0}"
    [ -f "$yaml_path" ] && command -v ruby >/dev/null 2>&1 && [ -f "$OC_RB" ] || return 0

    if [ "$force_refresh" -ne 1 ] && [ -f "$OC_PROXY_CACHE" ]; then
        local now_ts file_ts
        now_ts=$(date +%s 2>/dev/null || echo 0)
        file_ts=$(date -r "$OC_PROXY_CACHE" +%s 2>/dev/null || echo 0)
        if [ "$((now_ts - file_ts))" -lt 1800 ]; then
            return 0
        fi
    fi

    local tmp_out="${OC_PROXY_CACHE}.tmp.$$"
    : > "$tmp_out"
    local raw_list
    raw_list=$(ruby "$OC_RB" discover "$yaml_path" 2>/dev/null)
    if [ -n "$raw_list" ]; then
        # Save ALL subscription proxy server domains so MATCH-Guard always excludes proxy nodes
        local all_srv_tmp="/tmp/mt_oc_all_proxy_servers.tmp.$$"
        printf '%s\n' "$raw_list" | awk -F'|' 'NF>=2 && $2!="" {print tolower($2)}' | sort -u > "$all_srv_tmp"
        mv -f "$all_srv_tmp" "/tmp/mt_oc_all_proxy_servers" 2>/dev/null || rm -f "$all_srv_tmp"
        local checked_ok=" " checked_bad=" "
        local old_ifs="$IFS"
        IFS='
'
        for row in $raw_list; do
            IFS="$old_ifs"
            local pname psrv ptype
            pname=$(printf '%s' "$row" | cut -d'|' -f1)
            psrv=$(printf '%s' "$row" | cut -d'|' -f2)
            ptype=$(printf '%s' "$row" | cut -d'|' -f3)
            if [ -n "$psrv" ]; then
                case "$checked_ok" in
                    *" $psrv "*)
                        printf '%s|%s|%s\n' "$pname" "$psrv" "$ptype" >> "$tmp_out"
                        ;;
                    *)
                        case "$checked_bad" in
                            *" $psrv "*) ;;
                            *)
                                if check_domain "$psrv"; then
                                    checked_ok="${checked_ok}${psrv} "
                                    printf '%s|%s|%s\n' "$pname" "$psrv" "$ptype" >> "$tmp_out"
                                else
                                    checked_bad="${checked_bad}${psrv} "
                                fi
                                ;;
                        esac
                        ;;
                esac
            fi
            IFS='
'
        done
        IFS="$old_ifs"
    fi
    mv -f "$tmp_out" "$OC_PROXY_CACHE"
}

# Build temporary CF proxy node hosts and smart policy files for Ruby patcher
oc_patch_file() {
    local target_yaml="$1"
    local force_refresh="${2:-0}"
    [ -f "$target_yaml" ] && command -v ruby >/dev/null 2>&1 && [ -f "$OC_RB" ] || return 0

    config_load "$CONF"
    local enabled oc_enable oc_sync_hosts test_v6 smart_enable smart_boost_cf smart_cf_weight match_guard_en match_target match_auto_dir
    config_get_bool enabled config enabled 0
    config_get_bool oc_enable config oc_enable 1
    config_get_bool oc_sync_hosts config oc_sync_hosts 1
    config_get_bool test_v6 config test_ipv6 0
    config_get_bool smart_enable config smart_enable 0
    config_get_bool smart_boost_cf config smart_boost_cf_nodes 0
    config_get smart_cf_weight config smart_cf_weight "1.15"
    config_get_bool match_guard_en config match_guard_enable 1
    config_get match_target config match_proxy_target ""
    config_get_bool match_auto_dir config match_auto_direct 0

    local opt_v4="" opt_v6=""
    if [ "$enabled" -eq 1 ] && [ "$oc_enable" -eq 1 ] && [ "$oc_sync_hosts" -eq 1 ]; then
        opt_v4=$(uci get "${CONF}.config.optimal_ip" 2>/dev/null)
        [ "$test_v6" -eq 1 ] && opt_v6=$(uci get "${CONF}.config.optimal_ipv6" 2>/dev/null)
    else
        oc_sync_hosts=0
    fi

    local hosts_tmp="/tmp/mt_oc_hosts.$$"
    local smart_tmp="/tmp/mt_oc_smart.$$"
    local disabled_tmp="/tmp/mt_oc_disabled_groups.$$"
    : > "$hosts_tmp"
    : > "$smart_tmp"
    : > "$disabled_tmp"

    # Discover CF proxy node domains strictly from OpenClash proxies
    if [ "$oc_enable" -eq 1 ] && { [ "$oc_sync_hosts" -eq 1 ] || [ "$smart_boost_cf" -eq 1 ]; }; then
        discover_oc_cf_proxies "$target_yaml" "$force_refresh"
        if [ "$oc_sync_hosts" -eq 1 ] && [ -f "$OC_PROXY_CACHE" ]; then
            awk -F'|' 'NF>=2 && $2!="" {print $2}' "$OC_PROXY_CACHE" >> "$hosts_tmp"
        fi
    fi

    # Collect Mihomo Smart policy overrides
    if [ "$oc_enable" -eq 1 ] && [ "$smart_enable" -eq 1 ]; then
        local cf_boost_expr=""
        if [ "$smart_boost_cf" -eq 1 ] && [ -f "$OC_PROXY_CACHE" ]; then
            local escaped_names
            escaped_names=$(awk -F'|' 'NF>=1 && $1!="" {
                s=$1
                gsub(/[.\\+*?\[\]^$(){}|]/, "\\\\&", s)
                out = (out == "" ? s : out "|" s)
            } END { print out }' "$OC_PROXY_CACHE")
            if [ -n "$escaped_names" ] && printf '%s' "$smart_cf_weight" | grep -Eq '^[0-9]+(\.[0-9]+)?$'; then
                cf_boost_expr="${escaped_names}:${smart_cf_weight}"
            fi
        fi

        local smart_global_strategy smart_global_lgbm smart_global_collect smart_global_asn smart_global_tol smart_global_prio
        config_get smart_global_strategy config smart_strategy "keep"
        config_get smart_global_lgbm config smart_uselightgbm "keep"
        config_get smart_global_collect config smart_collectdata "keep"
        config_get smart_global_asn config smart_prefer_asn "keep"
        config_get smart_global_tol config smart_tolerance ""
        config_get smart_global_prio config smart_policy_priority ""

        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "*" "$smart_global_strategy" "$smart_global_lgbm" "$smart_global_collect" \
            "$smart_global_asn" "$smart_global_tol" "$smart_global_prio" "$cf_boost_expr" >> "$smart_tmp"

        _collect_smart_cb() {
            local s="$1"
            local s_en s_grp s_str s_lgbm s_col s_asn s_tol s_prio
            config_get_bool s_en "$s" enabled 1
            [ "$s_en" -eq 1 ] || return
            config_get s_grp "$s" group ""
            [ -n "$s_grp" ] || return
            config_get s_str "$s" strategy "keep"
            config_get s_lgbm "$s" uselightgbm "keep"
            config_get s_col "$s" collectdata "keep"
            config_get s_asn "$s" prefer_asn "keep"
            config_get s_tol "$s" tolerance ""
            config_get s_prio "$s" policy_priority ""
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$s_grp" "$s_str" "$s_lgbm" "$s_col" "$s_asn" "$s_tol" "$s_prio" "$cf_boost_expr" >> "$smart_tmp"
        }
        config_foreach _collect_smart_cb smart_policy
    fi

    # Ensure MATCH-Guard provider YAML files exist before patching runtime YAML
    local match_cfg_arg="0||0"
    if [ "$oc_enable" -eq 1 ] && [ "$match_guard_en" -eq 1 ]; then
        mkdir -p /etc/openclash/rule_provider 2>/dev/null
        [ -f /etc/openclash/rule_provider/mt_match_proxy.yaml ] || printf "payload:\n  - 'mt-match-empty.invalid'\n" > /etc/openclash/rule_provider/mt_match_proxy.yaml
        [ -f /etc/openclash/rule_provider/mt_match_proxy_ip.yaml ] || printf "payload:\n  - '198.51.100.254/32'\n" > /etc/openclash/rule_provider/mt_match_proxy_ip.yaml
        [ -f /etc/openclash/rule_provider/mt_match_direct.yaml ] || printf "payload:\n  - 'mt-match-direct-empty.invalid'\n" > /etc/openclash/rule_provider/mt_match_direct.yaml
        match_cfg_arg="1|${match_target}|${match_auto_dir}"
    fi

    # Collect temporarily disabled proxy-groups (Mode A: shelve group + skip referencing rules)
    if [ "$oc_enable" -eq 1 ]; then
        _collect_disabled_grp_cb() {
            local g="$1"
            [ -n "$g" ] && printf '%s\n' "$g" >> "$disabled_tmp"
        }
        config_list_foreach config disabled_groups _collect_disabled_grp_cb
    fi

    local patch_res
    patch_res=$(ruby "$OC_RB" patch "$target_yaml" "$opt_v4" "$opt_v6" "$oc_sync_hosts" \
        "$hosts_tmp" "$smart_tmp" "$match_cfg_arg" "$disabled_tmp" 2>&1)
    local rc=$?
    rm -f "$hosts_tmp" "$smart_tmp" "$disabled_tmp"
    [ "$rc" -eq 0 ] && printf '%s' "$patch_res"
    return "$rc"
}

close_openclash_conns() {
    local old_v4="$1"
    local old_v6="$2"
    local new_v4="$3"
    local new_v6="$4"
    local force_flag="$5"
    [ -f "$OC_LUA" ] || return 0

    local dom_csv="" proxy_csv=""
    if [ -f "$OC_PROXY_CACHE" ]; then
        dom_csv=$(awk -F'|' 'NF>=2 && $2!="" {print $2}' "$OC_PROXY_CACHE" | tr '\n' ',' | sed 's/,$//')
        proxy_csv=$(awk -F'|' 'NF>=2 && $1!="" {print $1}' "$OC_PROXY_CACHE" | tr '\n' ',' | sed 's/,$//')
    fi

    local extra=""
    [ "$force_flag" = "1" ] && extra="--force"

    local out
    out=$(/usr/bin/lua "$OC_LUA" close_conns \
        --old-v4 "$old_v4" --old-v6 "$old_v6" \
        --new-v4 "$new_v4" --new-v6 "$new_v6" \
        --domains "$dom_csv" --proxies "$proxy_csv" $extra 2>/dev/null)
    local closed
    closed=$(printf '%s' "$out" | sed -n 's/.*"closed":\([0-9]*\).*/\1/p')
    if [ -n "$closed" ] && [ "$closed" -gt 0 ] 2>/dev/null; then
        log "[OpenClash联动] 已精准断开 ${closed} 条 CF 代理节点的旧长连接，新优选 IP 已即时接管！"
    fi
    printf '%s' "$out"
}

sync_openclash() {
    local old_v4="$1"
    local old_v6="$2"
    local new_v4="$3"
    local new_v6="$4"
    local force_close="${5:-0}"
    local refresh_proxies="${6:-0}"

    [ -d /etc/openclash ] && command -v ruby >/dev/null 2>&1 && [ -f "$OC_RB" ] && [ -f "$OC_LUA" ] || return 0

    local runtime_yaml
    runtime_yaml=$(get_openclash_runtime_yaml) || return 0

    config_load "$CONF"
    local enabled oc_enable oc_close_conns
    config_get_bool enabled config enabled 0
    config_get_bool oc_enable config oc_enable 1
    config_get_bool oc_close_conns config oc_close_conns 1

    if ! acquire_oc_lock 20; then
        log "[OpenClash联动] 警告：等待 OpenClash 同步锁超时，已跳过本次并发同步。"
        return 1
    fi

    if [ "$oc_enable" -eq 1 ]; then
        install_oc_overwrite_hook
    else
        remove_oc_overwrite_hook
    fi

    local patch_out
    patch_out=$(oc_patch_file "$runtime_yaml" "$refresh_proxies")
    if [ $? -ne 0 ]; then
        release_oc_lock
        log "[OpenClash联动] 警告：写入运行时 YAML 失败，已跳过 OpenClash 热重载。"
        return 1
    fi

    # Hot-reload Mihomo in-memory if OpenClash is running
    if pgrep -f '/etc/openclash/clash' >/dev/null 2>&1; then
        local reload_out
        reload_out=$(/usr/bin/lua "$OC_LUA" reload_config "$runtime_yaml" 2>/dev/null)
        if printf '%s' "$reload_out" | grep -q '"status":"ok"'; then
            log "[OpenClash联动] 已无感热重载 Mihomo 内核配置 ($patch_out)，Clash CF 代理节点 hosts 与动态规则已同步生效！"
        else
            log "[OpenClash联动] 提示：Mihomo 热重载返回异常，将在下次 OpenClash 启动时通过覆写脚本生效。"
        fi

        if [ "$enabled" -eq 1 ] && [ "$oc_enable" -eq 1 ] && [ "$oc_close_conns" -eq 1 ]; then
            if [ "$force_close" = "1" ] || [ "$old_v4" != "$new_v4" ] || [ "$old_v6" != "$new_v6" ]; then
                close_openclash_conns "$old_v4" "$old_v6" "$new_v4" "$new_v6" "$force_close" >/dev/null
            fi
        fi
    fi
    release_oc_lock
    return 0
}

do_apply() {
    local prev_v4="${1:-}"
    local prev_v6="${2:-}"
    local force_close="${3:-0}"

    config_load "$CONF"
    local enabled test_v6 opt_v4 opt_v6 val_doms
    config_get_bool enabled config enabled 0
    if [ "$enabled" -ne 1 ]; then
        apply_dns "" ""
        sync_openclash "$prev_v4" "$prev_v6" "" "" "0" "0"
        log "优选服务已禁用：已清空本地 Hosts/Dnsmasq 及 OpenClash 优选解析规则。"
        return 0
    fi

    config_get_bool test_v6 config test_ipv6 0
    opt_v4=$(uci get "${CONF}.config.optimal_ip" 2>/dev/null)
    opt_v6=""
    if [ "$test_v6" -eq 1 ]; then
        opt_v6=$(uci get "${CONF}.config.optimal_ipv6" 2>/dev/null)
    fi
    [ -z "$prev_v4" ] && prev_v4="$opt_v4"
    [ -z "$prev_v6" ] && prev_v6="$opt_v6"

    val_doms=$(collect_cf_proxy_domains "0")
    apply_dns "$opt_v4" "$opt_v6" $val_doms
    log "已执行 apply: 刷新 Clash CF 代理节点解析 (节点域名: ${val_doms:-无} | IPv4: ${opt_v4:-无} | IPv6: ${opt_v6:-无})"
    sync_openclash "$prev_v4" "$prev_v6" "$opt_v4" "$opt_v6" "$force_close" "0"
}

# Pin a specific IP chosen by user from recent speedtest candidates
pin_ip() {
    local family="$1"
    local ip="$2"
    local colo="$3"
    local lat="$4"
    local spd="$5"

    is_valid_ip "$ip" || { echo "无效的 IP 地址"; return 1; }

    config_load "$CONF"
    local val_doms probe_dom
    val_doms=$(collect_cf_proxy_domains "0")
    probe_dom=$(printf '%s' "$val_doms" | awk '{print $1}')
    if [ -n "$probe_dom" ]; then
        verify_edge_ip "$ip" "$probe_dom"
        local vrc=$?
        if [ "$vrc" -eq 1 ]; then
            echo "节点 $ip 触发 Cloudflare Error 1034 (受限边缘 IP)，无法正常访问 $probe_dom，已拒绝切换"
            log "拒绝手动切换至受限边缘节点 $ip (对 $probe_dom 返回 Error 1034)"
            return 1
        elif [ "$vrc" -eq 2 ]; then
            echo "节点 $ip 对 $probe_dom HTTPS 连接失败或超时，已拒绝切换"
            log "拒绝手动切换至不可达节点 $ip (对 $probe_dom 连接失败)"
            return 1
        fi
    fi

    local now
    now=$(date "+%Y-%m-%d %H:%M:%S")
    if [ -z "$colo" ] || [ "$colo" = "N/A" ]; then
        local info
        info=$(get_ip_info "$ip")
        colo=$(echo "$info" | cut -d'|' -f1)
        if [ -z "$lat" ]; then
            lat=$(echo "$info" | cut -d'|' -f3)
        fi
    fi
    case "$lat" in
        *ms|超时|"") ;;
        *) lat="${lat} ms" ;;
    esac
    case "$spd" in
        *MB/s|"") ;;
        *) spd="${spd} MB/s" ;;
    esac

    local old_v4 old_v6
    old_v4=$(uci get "${CONF}.config.optimal_ip" 2>/dev/null)
    old_v6=$(uci get "${CONF}.config.optimal_ipv6" 2>/dev/null)

    if [ "$family" = "v6" ]; then
        uci set "${CONF}.config.optimal_ipv6=$ip"
        uci set "${CONF}.config.optimal_ipv6_colo=${colo:-N/A}"
        uci set "${CONF}.config.optimal_ipv6_latency=${lat}"
        uci set "${CONF}.config.optimal_ipv6_speed=${spd}"
    else
        uci set "${CONF}.config.optimal_ip=$ip"
        uci set "${CONF}.config.optimal_colo=${colo:-N/A}"
        uci set "${CONF}.config.optimal_latency=${lat}"
        uci set "${CONF}.config.optimal_speed=${spd}"
    fi
    uci set "${CONF}.config.last_run=$now"
    uci commit "$CONF"
    log "手动选用最优 ${family} IP: $ip [地区: ${colo:-N/A}] (延迟: ${lat:-N/A}, 带宽: ${spd:-N/A})"
    do_apply "$old_v4" "$old_v6" "1"
}

validate_cron_expr() {
    local expr="$1"
    [ -z "$expr" ] && return 1
    # Must be single line, strictly 5 whitespace-separated fields with only [0-9*/,-]
    printf '%s' "$expr" | awk '
        NR > 1 { exit 1 }
        NF != 5 { exit 1 }
        {
            for (i = 1; i <= 5; i++) {
                if ($i !~ /^[0-9*,\/-]+$/) exit 1
            }
            exit 0
        }
    '
}

update_cron() {
    local cron_file="/etc/crontabs/root"
    mkdir -p /etc/crontabs 2>/dev/null
    [ -f "$cron_file" ] || touch "$cron_file"

    local enabled cron_en cron_period cron_time cron_custom oc_en mg_en mg_period csv_en csv_sched
    config_load "$CONF"
    config_get_bool enabled config enabled 0
    config_get_bool cron_en config cron_enable 0
    config_get cron_period config cron_period "daily"
    config_get cron_time config cron_time 4
    config_get cron_custom config cron_custom ""
    config_get_bool oc_en config oc_enable 1
    config_get_bool mg_en config match_guard_enable 1
    config_get mg_period config match_guard_period "2m"
    config_get_bool csv_en config csv_auto_enable 1
    config_get csv_sched config csv_schedule "daily"

    sed -i -e "/mihomo_tuner\.sh/d" -e "/cf_speedtest\.sh/d" "$cron_file" 2>/dev/null || true

    if [ "$enabled" -eq 1 ]; then
        if [ "$cron_en" -eq 1 ]; then
            local cron_expr=""
            local desc=""
            case "$cron_period" in
                15m) cron_expr="*/15 * * * *"; desc="每 15 分钟" ;;
                30m) cron_expr="*/30 * * * *"; desc="每 30 分钟" ;;
                1h)  cron_expr="0 * * * *";    desc="每 1 小时" ;;
                2h)  cron_expr="0 */2 * * *";  desc="每 2 小时" ;;
                3h)  cron_expr="0 */3 * * *";  desc="每 3 小时" ;;
                4h)  cron_expr="0 */4 * * *";  desc="每 4 小时" ;;
                6h)  cron_expr="0 */6 * * *";  desc="每 6 小时" ;;
                8h)  cron_expr="0 */8 * * *";  desc="每 8 小时" ;;
                12h) cron_expr="0 */12 * * *"; desc="每 12 小时" ;;
                custom)
                    if validate_cron_expr "$cron_custom"; then
                        cron_expr="$cron_custom"
                        desc="自定义表达式 ($cron_custom)"
                    else
                        cron_expr="0 4 * * *"
                        desc="每天 04:00 (自定义 Cron 非法，已回退默认)"
                    fi
                    ;;
                daily|*)
                    local h="$cron_time"
                    printf '%s' "$h" | grep -Eq '^[0-9]+$' && [ "$h" -ge 0 ] && [ "$h" -le 23 ] || h=4
                    cron_expr="0 ${h} * * *"
                    desc="每天 $(printf '%02d' "$h"):00"
                    ;;
            esac
            echo "${cron_expr} /usr/share/mihomo_tuner/mihomo_tuner.sh run >/dev/null 2>&1" >> "$cron_file"
            log "已更新 CF 节点定时测速任务：${desc} [${cron_expr}]"
        fi
    else
        log "CF 节点定时测速任务已禁用"
    fi

    if [ "$oc_en" -eq 1 ] && [ "$mg_en" -eq 1 ]; then
        local mg_expr="*/2 * * * *"
        case "$mg_period" in
            1m)  mg_expr="* * * * *" ;;
            2m)  mg_expr="*/2 * * * *" ;;
            5m)  mg_expr="*/5 * * * *" ;;
            10m) mg_expr="*/10 * * * *" ;;
            15m) mg_expr="*/15 * * * *" ;;
        esac
        echo "${mg_expr} /usr/share/mihomo_tuner/mihomo_tuner.sh match_scan >/dev/null 2>&1" >> "$cron_file"
        log "已更新漏网流量 (MATCH) 定时巡检任务：[${mg_expr}]"
    fi

    if [ "$oc_en" -eq 1 ] && [ "$csv_en" -eq 1 ]; then
        local csv_expr="30 3 * * *"
        case "$csv_sched" in
            6h)    csv_expr="30 */6 * * *" ;;
            12h)   csv_expr="30 */12 * * *" ;;
            daily) csv_expr="30 3 * * *" ;;
        esac
        echo "${csv_expr} /usr/share/mihomo_tuner/mihomo_tuner.sh smart_csv maintain >/dev/null 2>&1" >> "$cron_file"
        log "已更新 Smart 权重数据去噪与轮转任务：[${csv_expr}]"
    fi
    /etc/init.d/cron reload 2>/dev/null || true
}

. /lib/functions.sh

case "$1" in
    run)
        run
        ;;
    stop)
        stop_run
        ;;
    discover_nodes)
        trim_log
        res_nodes=$(collect_cf_proxy_domains "1")
        log "已重新扫描 OpenClash CF 代理节点：${res_nodes:-无}"
        do_apply
        ;;
    check)
        if check_domain "$2"; then
            echo "valid"
            exit 0
        else
            echo "invalid"
            exit 1
        fi
        ;;
    cron)
        update_cron
        ;;
    apply)
        do_apply
        ;;
    oc_sync)
        config_load "$CONF"
        config_get_bool test_v6 config test_ipv6 0
        cur_v4=$(uci get "${CONF}.config.optimal_ip" 2>/dev/null)
        cur_v6=""
        [ "$test_v6" -eq 1 ] && cur_v6=$(uci get "${CONF}.config.optimal_ipv6" 2>/dev/null)
        sync_openclash "$cur_v4" "$cur_v6" "$cur_v4" "$cur_v6" "1" "1"
        ;;
    oc_patch)
        if acquire_oc_lock 20; then
            trap 'release_oc_lock' EXIT INT TERM
            oc_patch_file "$2" "0" >/dev/null
            rc=$?
            release_oc_lock
            exit "$rc"
        fi
        ;;
    oc_close_conns)
        config_load "$CONF"
        config_get_bool test_v6 config test_ipv6 0
        cur_v4=$(uci get "${CONF}.config.optimal_ip" 2>/dev/null)
        cur_v6=""
        [ "$test_v6" -eq 1 ] && cur_v6=$(uci get "${CONF}.config.optimal_ipv6" 2>/dev/null)
        close_openclash_conns "" "" "$cur_v4" "$cur_v6" "1"
        ;;
    oc_status)
        /usr/bin/lua "$OC_LUA" status
        ;;
    oc_flush_smart)
        /usr/bin/lua "$OC_LUA" flush_smart
        ;;
    match_scan)
        /usr/bin/lua "$MG_LUA" scan "$2"
        ;;
    match_status)
        /usr/bin/lua "$MG_LUA" status
        ;;
    smart_csv)
        shift
        sh "$CSV_SH" "$@"
        ;;
    pin)
        pin_ip "$2" "$3" "$4" "$5" "$6"
        ;;
    select_optimal)
        config_load "$CONF"
        select_optimal_ip "$2" "$3" "$4"
        echo "$SEL_OPT_IP|$SEL_OPT_SPEED|$SEL_OPT_LAT|$SEL_OPT_COLO"
        ;;
    *)
        echo "Usage: $0 {run|stop|discover_nodes|check <domain>|cron|apply|oc_sync|oc_patch <yaml>|oc_close_conns|oc_status|match_scan|match_status|pin <v4|v6> <ip> [colo] [lat] [speed]}"
        exit 1
        ;;
esac
