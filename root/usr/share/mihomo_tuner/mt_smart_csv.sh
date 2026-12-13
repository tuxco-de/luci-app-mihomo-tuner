#!/bin/sh
# Streaming denoiser, retention trimmer & rotator for Mihomo Smart smart_weight_data.csv
# Designed for OpenWrt BusyBox ash + awk (O(1) RAM on 100MB+ CSV files)

CONF="mihomo_tuner"
CSV_FILE="${MT_SMART_CSV_FILE:-/etc/openclash/smart_weight_data.csv}"
ARCHIVE_DIR="${MT_SMART_ARCHIVE_DIR:-/etc/mihomo_tuner/smart_archives}"
LAST_RUN_FILE="${MT_SMART_CSV_STATE:-/etc/mihomo_tuner/csv_last_run.json}"
LOCK_FILE="${MT_SMART_CSV_LOCK:-/var/run/mt_smart_csv.lock}"
LOCK_DIR="${LOCK_FILE}.d"
LOCK_HELD=0
TMP_CLEANUP_LIST=""
LOGFILE="${MT_LOGFILE:-/var/log/mihomo_tuner.log}"

log() {
    local msg="[$(date "+%Y-%m-%d %H:%M:%S")] [Smart数据治理] $1"
    mkdir -p "$(dirname "$LOGFILE")" 2>/dev/null || true
    echo "$msg" >> "$LOGFILE" 2>/dev/null || true
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\r\n' '  '
}

file_size_bytes() {
    local f="$1"
    [ -f "$f" ] || { echo 0; return; }
    wc -c < "$f" 2>/dev/null | tr -d '[:space:]'
}

calc_cutoff_date() {
    local days="$1"
    [ -z "$days" ] || [ "$days" -le 0 ] 2>/dev/null && { echo ""; return; }
    if command -v lua >/dev/null 2>&1; then
        lua -e "print(os.date('%Y-%m-%d', os.time() - (${days} * 86400)))" 2>/dev/null && return
    fi
    if command -v ruby >/dev/null 2>&1; then
        ruby -e "puts (Time.now - ${days} * 86400).strftime('%Y-%m-%d')" 2>/dev/null && return
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import datetime; print((datetime.date.today()-datetime.timedelta(days=${days})).isoformat())" 2>/dev/null && return
    fi
    date -d "${days} days ago" "+%Y-%m-%d" 2>/dev/null || echo ""
}

load_cfg() {
    CSV_AUTO_EN="1"
    CSV_MAX_MB="50"
    CSV_MAX_ROWS="50000"
    CSV_KEEP_DAYS="14"
    CSV_FILTER_DNS="1"
    CSV_FILTER_MICRO="1"
    CSV_DEDUP="1"
    CSV_ARCHIVE_EN="1"
    CSV_ARCHIVE_KEEP="3"

    if [ -r /lib/functions.sh ] && command -v uci >/dev/null 2>&1; then
        . /lib/functions.sh
        config_load "$CONF" 2>/dev/null || true
        config_get_bool CSV_AUTO_EN config csv_auto_enable 1
        config_get CSV_MAX_MB config csv_max_mb 50
        config_get CSV_MAX_ROWS config csv_max_rows 50000
        config_get CSV_KEEP_DAYS config csv_keep_days 14
        config_get_bool CSV_FILTER_DNS config csv_filter_dns 1
        config_get_bool CSV_FILTER_MICRO config csv_filter_micro 1
        config_get_bool CSV_DEDUP config csv_dedup 1
        config_get_bool CSV_ARCHIVE_EN config csv_archive_enable 1
        config_get CSV_ARCHIVE_KEEP config csv_archive_keep 3
    fi

    # Allow environment overrides (useful for unit tests & CLI invocations)
    [ -n "${MT_CSV_MAX_MB:-}" ] && CSV_MAX_MB="$MT_CSV_MAX_MB"
    [ -n "${MT_CSV_MAX_ROWS:-}" ] && CSV_MAX_ROWS="$MT_CSV_MAX_ROWS"
    [ -n "${MT_CSV_KEEP_DAYS:-}" ] && CSV_KEEP_DAYS="$MT_CSV_KEEP_DAYS"
    [ -n "${MT_CSV_FILTER_DNS:-}" ] && CSV_FILTER_DNS="$MT_CSV_FILTER_DNS"
    [ -n "${MT_CSV_FILTER_MICRO:-}" ] && CSV_FILTER_MICRO="$MT_CSV_FILTER_MICRO"
    [ -n "${MT_CSV_DEDUP:-}" ] && CSV_DEDUP="$MT_CSV_DEDUP"
    [ -n "${MT_CSV_ARCHIVE_EN:-}" ] && CSV_ARCHIVE_EN="$MT_CSV_ARCHIVE_EN"
    [ -n "${MT_CSV_ARCHIVE_KEEP:-}" ] && CSV_ARCHIVE_KEEP="$MT_CSV_ARCHIVE_KEEP"

    # Sanitize numeric bounds
    printf '%s' "$CSV_MAX_MB" | grep -Eq '^[0-9]+$' && [ "$CSV_MAX_MB" -ge 5 ] || CSV_MAX_MB=50
    printf '%s' "$CSV_MAX_ROWS" | grep -Eq '^[0-9]+$' && [ "$CSV_MAX_ROWS" -ge 500 ] || CSV_MAX_ROWS=50000
    printf '%s' "$CSV_KEEP_DAYS" | grep -Eq '^[0-9]+$' || CSV_KEEP_DAYS=14
    printf '%s' "$CSV_ARCHIVE_KEEP" | grep -Eq '^[0-9]+$' && [ "$CSV_ARCHIVE_KEEP" -ge 1 ] || CSV_ARCHIVE_KEEP=3
}

acquire_lock() {
    mkdir -p "$(dirname "$LOCK_DIR")" 2>/dev/null || true
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        echo "$$" > "${LOCK_DIR}/pid"
        LOCK_HELD=1
        return 0
    fi
    if [ -f "${LOCK_DIR}/pid" ]; then
        local old_pid
        old_pid=$(cat "${LOCK_DIR}/pid" 2>/dev/null)
        if [ -n "$old_pid" ] && ! kill -0 "$old_pid" 2>/dev/null; then
            rm -rf "$LOCK_DIR" 2>/dev/null || true
            if mkdir "$LOCK_DIR" 2>/dev/null; then
                echo "$$" > "${LOCK_DIR}/pid"
                LOCK_HELD=1
                return 0
            fi
        fi
    fi
    return 1
}

release_lock() {
    if [ "$LOCK_HELD" -eq 1 ]; then
        LOCK_HELD=0
        rm -rf "$LOCK_DIR" 2>/dev/null || true
    fi
}

cleanup_on_exit() {
    if [ -n "$TMP_CLEANUP_LIST" ]; then
        # shellcheck disable=SC2086
        rm -f $TMP_CLEANUP_LIST 2>/dev/null || true
    fi
    release_lock
}

prune_archives() {
    local keep="$1"
    [ -d "$ARCHIVE_DIR" ] || return 0
    local idx=0
    local f
    for f in $(ls -1t "$ARCHIVE_DIR"/smart_weight_*.csv.gz 2>/dev/null); do
        idx=$((idx + 1))
        if [ "$idx" -gt "$keep" ]; then
            rm -f "$f"
        fi
    done
}

list_archives_json() {
    [ -d "$ARCHIVE_DIR" ] || { printf '[]'; return; }
    printf '['
    local first=1
    local f
    for f in $(ls -1t "$ARCHIVE_DIR"/smart_weight_*.csv.gz 2>/dev/null); do
        [ -f "$f" ] || continue
        local bname sz_bytes sz_kb
        bname=$(basename "$f")
        sz_bytes=$(file_size_bytes "$f")
        sz_kb=$(awk -v b="$sz_bytes" 'BEGIN { printf "%.1f", b / 1024 }')
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '{"name":"%s","size_kb":%s}' "$(json_escape "$bname")" "$sz_kb"
    done
    printf ']'
}

# Unified single-pass streaming AWK engine for both inspect & maintain (O(1) RAM)
run_csv_awk() {
    local mode="$1"
    local cutoff="$2"
    local out_file="$3"
    local sz_bytes="${4:-0}"
    local sz_mb="${5:-0}"
    local archives_json="${6:-[]}"
    local last_run_json="${7:-null}"

    awk -F',' \
        -v mode="$mode" \
        -v out_file="$out_file" \
        -v f_dns="$CSV_FILTER_DNS" \
        -v f_micro="$CSV_FILTER_MICRO" \
        -v f_dedup="$CSV_DEDUP" \
        -v cutoff="$cutoff" \
        -v sz_bytes="$sz_bytes" \
        -v sz_mb="$sz_mb" \
        -v max_mb="$CSV_MAX_MB" \
        -v max_rows="$CSV_MAX_ROWS" \
        -v keep_days="$CSV_KEEP_DAYS" \
        -v archives_json="$archives_json" \
        -v last_run_json="$last_run_json" '
    function is_doh_host(h) {
        lh = tolower(h)
        return (lh == "dns.google" || lh == "cloudflare-dns.com" || lh == "mozilla.cloudflare-dns.com" ||
                lh == "dns.quad9.net" || lh == "dns.alidns.com" || lh == "dns.pub" ||
                lh == "public.dns.iij.jp" || lh == "dns.nextdns.io" ||
                index(lh, "doh.") == 1 || index(lh, "dns.adguard") == 1)
    }
    function esc(s) {
        gsub(/\\/, "\\\\", s)
        gsub(/"/, "\\\"", s)
        gsub(/\r/, "", s)
        return s
    }
    NR == 1 {
        if (mode == "maintain") print $0 > out_file
        next
    }
    NF < 38 { malformed++; next }
    {
        total++
        ul = $5 + 0
        dl = $9 + 0
        dl_rate = $11 + 0
        dur = $13 + 0
        loss = $18 + 0
        grp = $31
        node = $32
        host = $(NF - 6)
        port = $(NF - 4)
        ts = $NF
        gsub(/\r/, "", ts)
        ts_date = substr(ts, 1, 10)

        if (mode == "inspect") {
            if (ts != "") {
                if (oldest == "" || ts < oldest) oldest = ts
                if (newest == "" || ts > newest) newest = ts
            }
            grp_total[grp]++
        }

        if (f_dns == 1 && (port == "53" || port == "853" || port == "5353" || port == "123" || is_doh_host(host))) {
            dns_rows++
            next
        }
        if (cutoff != "" && ts_date != "" && ts_date < cutoff) {
            expired_rows++
            next
        }
        if (f_micro == 1 && dl <= 0 && dl_rate <= 0 && ul < 0.01 && dur < 0.01 && loss <= 0) {
            micro_rows++
            next
        }
        if (f_dedup == 1) {
            ts_sec = substr(ts, 1, 19)
            dkey = grp "|" node "|" host "|" port "|" ts_sec
            if (dkey == prev_dkey) {
                dup_rows++
                next
            }
            prev_dkey = dkey
        }
        clean_rows++
        if (mode == "inspect") {
            grp_clean[grp]++
        } else {
            print $0 > out_file
        }
    }
    END {
        if (mode == "maintain") {
            close(out_file)
            printf "TOTAL=%d\nDNS=%d\nMICRO=%d\nDUP=%d\nEXPIRED=%d\nKEPT=%d\n", \
                total + 0, dns_rows + 0, micro_rows + 0, dup_rows + 0, expired_rows + 0, clean_rows + 0
        } else {
            noise = total - clean_rows
            noise_pct = (total > 0) ? (noise * 100.0 / total) : 0
            printf "{\"status\":\"ok\",\"exists\":true,\"size_bytes\":%s,\"size_mb\":%s,\"total_rows\":%d,\"dns_rows\":%d,\"micro_rows\":%d,\"dup_rows\":%d,\"expired_rows\":%d,\"clean_rows\":%d,\"noise_pct\":%.1f,\"oldest_ts\":\"%s\",\"newest_ts\":\"%s\",\"max_mb\":%s,\"max_rows\":%s,\"keep_days\":%s,\"groups\":[", \
                sz_bytes, sz_mb, total, dns_rows + 0, micro_rows + 0, dup_rows + 0, expired_rows + 0, clean_rows + 0, noise_pct, esc(oldest), esc(newest), max_mb, max_rows, keep_days
            first = 1
            for (g in grp_total) {
                if (!first) printf ","
                first = 0
                printf "{\"name\":\"%s\",\"total\":%d,\"clean\":%d}", esc(g), grp_total[g] + 0, grp_clean[g] + 0
            }
            printf "],\"archives\":%s,\"last_run\":%s}\n", archives_json, last_run_json
        }
    }' "$CSV_FILE"
}

# Streaming AWK inspection (single pass, immune to commas inside quoted asn_raw via NF-offset)
cmd_inspect() {
    load_cfg
    local archives_json
    archives_json=$(list_archives_json)
    local last_run_json="null"
    if [ -f "$LAST_RUN_FILE" ] && [ -s "$LAST_RUN_FILE" ]; then
        last_run_json=$(cat "$LAST_RUN_FILE" 2>/dev/null || echo "null")
    fi

    if [ ! -f "$CSV_FILE" ]; then
        printf '{"status":"ok","exists":false,"size_bytes":0,"size_mb":0,"total_rows":0,"dns_rows":0,"micro_rows":0,"dup_rows":0,"expired_rows":0,"clean_rows":0,"noise_pct":0,"oldest_ts":"","newest_ts":"","max_mb":%s,"max_rows":%s,"keep_days":%s,"groups":[],"archives":%s,"last_run":%s}\n' \
            "$CSV_MAX_MB" "$CSV_MAX_ROWS" "$CSV_KEEP_DAYS" "$archives_json" "$last_run_json"
        return 0
    fi

    local sz_bytes sz_mb cutoff
    sz_bytes=$(file_size_bytes "$CSV_FILE")
    sz_mb=$(awk -v b="$sz_bytes" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')
    cutoff=$(calc_cutoff_date "$CSV_KEEP_DAYS")

    run_csv_awk "inspect" "$cutoff" "" "$sz_bytes" "$sz_mb" "$archives_json" "$last_run_json"
}

cmd_maintain() {
    local force=0
    local arg
    for arg in "$@"; do
        [ "$arg" = "--force" ] && force=1
    done

    load_cfg

    if [ ! -f "$CSV_FILE" ]; then
        printf '{"status":"ok","skipped":true,"message":"未找到 smart_weight_data.csv，无需清理"}\n'
        return 0
    fi

    if [ "$force" -ne 1 ] && [ "$CSV_AUTO_EN" -ne 1 ]; then
        printf '{"status":"ok","skipped":true,"message":"自动数据治理未启用"}\n'
        return 0
    fi

    if ! acquire_lock; then
        printf '{"status":"busy","message":"已有数据治理任务在运行"}\n'
        return 0
    fi
    trap 'cleanup_on_exit' EXIT INT TERM

    local before_bytes before_mb cutoff
    before_bytes=$(file_size_bytes "$CSV_FILE")
    before_mb=$(awk -v b="$before_bytes" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')
    cutoff=$(calc_cutoff_date "$CSV_KEEP_DAYS")

    local csv_dir tmp_clean tmp_final stats_file tmp_free_kb need_kb
    csv_dir=$(dirname "$CSV_FILE")
    tmp_free_kb=$(df -Pk /tmp 2>/dev/null | awk 'NR==2 {print $4}')
    need_kb=$(( (before_bytes / 1024) * 2 + 4096 ))
    if [ -n "$tmp_free_kb" ] && [ "$tmp_free_kb" -ge "$need_kb" ] 2>/dev/null; then
        tmp_clean="/tmp/.mt_smart_weight_clean.$$"
    else
        tmp_clean="${csv_dir}/.smart_weight_clean.$$"
    fi
    tmp_final="${csv_dir}/.smart_weight_final.$$"
    stats_file="/tmp/.mt_csv_stats.$$"
    TMP_CLEANUP_LIST="$tmp_clean $tmp_final $stats_file"

    # Single-pass streaming denoise & retention filter
    run_csv_awk "maintain" "$cutoff" "$tmp_clean" > "$stats_file"

    if [ ! -s "$tmp_clean" ]; then
        rm -f "$tmp_clean" "$tmp_final" "$stats_file"
        release_lock
        printf '{"status":"error","message":"去噪处理异常，已保护原文件不变"}\n'
        return 1
    fi

    local TOTAL=0 DNS=0 MICRO=0 DUP=0 EXPIRED=0 KEPT=0
    . "$stats_file"
    rm -f "$stats_file"

    # Archive clean dataset before rotating when size >= threshold or rows > max_rows (or forced with rows)
    local archived_file=""
    local need_rotate=0
    local threshold_bytes=$((CSV_MAX_MB * 1024 * 1024))
    [ "$before_bytes" -ge "$threshold_bytes" ] && need_rotate=1
    [ "$KEPT" -gt "$CSV_MAX_ROWS" ] && need_rotate=1

    if [ "$CSV_ARCHIVE_EN" -eq 1 ] && [ "$KEPT" -gt 0 ] && { [ "$need_rotate" -eq 1 ] || [ "$force" -eq 1 ]; }; then
        mkdir -p "$ARCHIVE_DIR" 2>/dev/null || true
        local stamp arch_path
        stamp=$(date "+%Y%m%d_%H%M%S")
        arch_path="${ARCHIVE_DIR}/smart_weight_${stamp}.csv.gz"
        if gzip -c "$tmp_clean" > "${arch_path}.tmp" 2>/dev/null; then
            mv -f "${arch_path}.tmp" "$arch_path"
            archived_file=$(basename "$arch_path")
            prune_archives "$CSV_ARCHIVE_KEEP"
        else
            rm -f "${arch_path}.tmp"
        fi
    fi

    # Apply max_rows tail cap if clean rows still exceed CSV_MAX_ROWS (always keeping header)
    local final_rows="$KEPT"
    local rotated_rows=0
    if [ "$KEPT" -gt "$CSV_MAX_ROWS" ]; then
        head -n 1 "$tmp_clean" > "$tmp_final"
        tail -n "$CSV_MAX_ROWS" "$tmp_clean" >> "$tmp_final"
        rotated_rows=$((KEPT - CSV_MAX_ROWS))
        final_rows="$CSV_MAX_ROWS"
        rm -f "$tmp_clean"
    else
        cp -f "$tmp_clean" "$tmp_final" && rm -f "$tmp_clean"
    fi

    chmod 644 "$tmp_final" 2>/dev/null || true
    mv -f "$tmp_final" "$CSV_FILE"

    local after_bytes after_mb now_str
    after_bytes=$(file_size_bytes "$CSV_FILE")
    after_mb=$(awk -v b="$after_bytes" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')
    now_str=$(date "+%Y-%m-%d %H:%M:%S")

    local summary_json
    summary_json=$(printf '{"time":"%s","before_mb":%s,"after_mb":%s,"total_rows":%d,"kept_rows":%d,"dns_dropped":%d,"micro_dropped":%d,"dup_dropped":%d,"expired_dropped":%d,"rotated_dropped":%d,"archived":"%s"}' \
        "$now_str" "$before_mb" "$after_mb" "$TOTAL" "$final_rows" "$DNS" "$MICRO" "$DUP" "$EXPIRED" "$rotated_rows" "$(json_escape "$archived_file")")

    mkdir -p "$(dirname "$LAST_RUN_FILE")" 2>/dev/null || true
    printf '%s\n' "$summary_json" > "$LAST_RUN_FILE" 2>/dev/null || true

    local arch_msg=""
    [ -n "$archived_file" ] && arch_msg="，已归档 ${archived_file}"
    log "去噪与轮转完成：${before_mb} MB (${TOTAL} 行) → ${after_mb} MB (${final_rows} 行) [剔除 DNS/DoH:${DNS}, 微连接:${MICRO}, 重复:${DUP}, 过期:${EXPIRED}, 超限轮转:${rotated_rows}${arch_msg}]"

    release_lock
    printf '{"status":"ok","summary":%s,"message":"去噪轮转完成：%s MB → %s MB（保留 %d 条高质量样本）"}\n' \
        "$summary_json" "$before_mb" "$after_mb" "$final_rows"
}

cmd_reset() {
    load_cfg
    if [ ! -f "$CSV_FILE" ]; then
        printf '{"status":"ok","message":"文件不存在，无需重置"}\n'
        return 0
    fi
    if ! acquire_lock; then
        printf '{"status":"busy","message":"已有数据治理任务在运行"}\n'
        return 0
    fi
    trap 'cleanup_on_exit' EXIT INT TERM

    local before_bytes before_mb archived_file=""
    before_bytes=$(file_size_bytes "$CSV_FILE")
    before_mb=$(awk -v b="$before_bytes" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')

    # Archive current file before resetting if non-empty (> 1 line) and archive enabled
    local line_cnt
    line_cnt=$(wc -l < "$CSV_FILE" 2>/dev/null | tr -d '[:space:]')
    if [ "$CSV_ARCHIVE_EN" -eq 1 ] && [ "${line_cnt:-0}" -gt 1 ]; then
        mkdir -p "$ARCHIVE_DIR" 2>/dev/null || true
        local stamp arch_path
        stamp=$(date "+%Y%m%d_%H%M%S")
        arch_path="${ARCHIVE_DIR}/smart_weight_reset_${stamp}.csv.gz"
        if gzip -c "$CSV_FILE" > "${arch_path}.tmp" 2>/dev/null; then
            mv -f "${arch_path}.tmp" "$arch_path"
            archived_file=$(basename "$arch_path")
            prune_archives "$CSV_ARCHIVE_KEEP"
        else
            rm -f "${arch_path}.tmp"
        fi
    fi

    local csv_dir tmp_hdr
    csv_dir=$(dirname "$CSV_FILE")
    tmp_hdr="${csv_dir}/.smart_weight_hdr.$$"
    TMP_CLEANUP_LIST="$tmp_hdr"
    head -n 1 "$CSV_FILE" > "$tmp_hdr"
    chmod 644 "$tmp_hdr" 2>/dev/null || true
    mv -f "$tmp_hdr" "$CSV_FILE"

    local now_str
    now_str=$(date "+%Y-%m-%d %H:%M:%S")
    mkdir -p "$(dirname "$LAST_RUN_FILE")" 2>/dev/null || true
    printf '{"time":"%s","before_mb":%s,"after_mb":0.00,"total_rows":%d,"kept_rows":0,"dns_dropped":0,"micro_dropped":0,"dup_dropped":0,"expired_dropped":0,"rotated_dropped":%d,"archived":"%s"}\n' \
        "$now_str" "$before_mb" "$(( ${line_cnt:-1} - 1 ))" "$(( ${line_cnt:-1} - 1 ))" "$(json_escape "$archived_file")" > "$LAST_RUN_FILE" 2>/dev/null || true

    log "已重置 smart_weight_data.csv（保留 40 列标准表头，原体积 ${before_mb} MB，归档：${archived_file:-无}），Mihomo 将立即恢复采集新数据"
    release_lock
    printf '{"status":"ok","archived":"%s","message":"已归档并重置 smart_weight_data.csv（保留表头），Mihomo 将立即重新采集干净数据！"}\n' "$(json_escape "$archived_file")"
}

cmd_clear_archives() {
    if [ -d "$ARCHIVE_DIR" ]; then
        rm -f "$ARCHIVE_DIR"/smart_weight_*.csv.gz
    fi
    log "已清空所有 Smart 权重数据归档文件"
    printf '{"status":"ok","message":"已清空所有历史归档压缩包"}\n'
}

case "${1:-}" in
    inspect)        cmd_inspect ;;
    maintain)       shift; cmd_maintain "$@" ;;
    reset)          cmd_reset ;;
    clear_archives) cmd_clear_archives ;;
    *)
        echo "Usage: $0 {inspect|maintain [--force]|reset|clear_archives}" >&2
        exit 1
        ;;
esac
