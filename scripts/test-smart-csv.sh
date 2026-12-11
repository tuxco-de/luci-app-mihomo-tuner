#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CSV_SH="${ROOT_DIR}/root/usr/share/mihomo_tuner/mt_smart_csv.sh"

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

TEST_CSV="${TMPD}/smart_weight_data.csv"
TEST_ARCH="${TMPD}/archives"
TEST_STATE="${TMPD}/last_run.json"
TEST_LOCK="${TMPD}/csv.lock"
TEST_LOG="${TMPD}/tuner.log"

TODAY="$(date '+%Y-%m-%d')"
OLD_DATE="2025-01-01"

HDR="success,failure,connect_time,latency,upload_mb,history_upload_mb,maxuploadrate_kb,history_maxuploadrate_kb,download_mb,history_download_mb,maxdownloadrate_kb,history_maxdownloadrate_kb,duration_minutes,history_duration_minutes,last_used_seconds,is_udp,is_tcp,loss_rate,cumul_loss_rate,asn_feature,country_feature,address_feature,port_feature,traffic_ratio,traffic_density,connection_type_feature,asn_hash,host_hash,ip_hash,geoip_hash,group_name,node_name,asn_raw,host_raw,ip_raw,port_raw,geoip_raw,weight,weight_source,timestamp"

# Helper to emit a realistic 40-col row (including quoted ASN with comma!)
emit_row() {
    local ul="$1" dl="$2" dlrate="$3" dur="$4" loss="$5" asn="$6" host="$7" port="$8" ts="$9"
    printf '100,1,1.1,4.5,%s,1.0,2.0,2.0,%s,1.0,%s,3.0,%s,0.5,1.0,0,1,%s,0,1,0,1,1,0.5,0.5,1,10,20,30,0,Download,HK-Node,%s,%s,1.2.3.4,%s,HK,1.15,LightGBM,%s\n' \
        "$ul" "$dl" "$dlrate" "$dur" "$loss" "$asn" "$host" "$port" "$ts"
}

{
    echo "$HDR"
    # 1. DNS port 853 noise with quoted ASN containing comma
    emit_row "0.001" "0.000" "0.000" "0.001" "0.000" '"13335 Cloudflare, Inc."' "unknown" "853" "${TODAY}T10:00:01+08:00"
    # 2. DoH host noise on port 443
    emit_row "0.002" "0.010" "2.500" "0.100" "0.000" '"15169 Google LLC"' "dns.google" "443" "${TODAY}T10:00:02+08:00"
    # 3. Expired sample (older than 14 days)
    emit_row "0.050" "5.000" "8.500" "0.500" "0.000" '"13335 Cloudflare, Inc."' "cdn.example.com" "443" "${OLD_DATE}T10:00:03+08:00"
    # 4. Zero-download micro-connection noise (loss=0)
    emit_row "0.001" "0.000" "0.000" "0.002" "0.000" '"13335 Cloudflare, Inc."' "ping.example.com" "443" "${TODAY}T10:00:04+08:00"
    # 5. Real failure sample (dl=0, but loss_rate > 0 -> MUST BE KEPT!)
    emit_row "0.001" "0.000" "0.000" "0.002" "1.000" '"13335 Cloudflare, Inc."' "fail.example.com" "443" "${TODAY}T10:00:05+08:00"
    # 6. Clean high-download sample + burst duplicate in exact same second
    emit_row "0.050" "12.50" "9.200" "0.800" "0.000" '"13335 Cloudflare, Inc."' "dl.example.com" "443" "${TODAY}T10:00:06+08:00"
    emit_row "0.050" "12.50" "9.200" "0.800" "0.000" '"13335 Cloudflare, Inc."' "dl.example.com" "443" "${TODAY}T10:00:06+08:00"
    # 7. Second clean sample (next second)
    emit_row "0.020" "3.100" "7.400" "0.250" "0.000" '"15169 Google LLC"' "video.example.com" "443" "${TODAY}T10:00:07+08:00"
} > "$TEST_CSV"

export MT_SMART_CSV_FILE="$TEST_CSV"
export MT_SMART_ARCHIVE_DIR="$TEST_ARCH"
export MT_SMART_CSV_STATE="$TEST_STATE"
export MT_SMART_CSV_LOCK="$TEST_LOCK"
export MT_LOGFILE="$TEST_LOG"
export MT_CSV_KEEP_DAYS=14
export MT_CSV_MAX_ROWS=500
export MT_CSV_ARCHIVE_EN=1
export MT_CSV_ARCHIVE_KEEP=2

echo "=== 1. Test inspect ==="
INS="$(sh "$CSV_SH" inspect)"
echo "$INS"
echo "$INS" | jq -e '.status == "ok" and .total_rows == 8 and .dns_rows == 2 and .expired_rows == 1 and .micro_rows == 1 and .dup_rows == 1 and .clean_rows == 3' >/dev/null

echo "=== 2. Test maintain --force ==="
MNT="$(sh "$CSV_SH" maintain --force)"
echo "$MNT"
echo "$MNT" | jq -e '.status == "ok" and .summary.kept_rows == 3 and .summary.dns_dropped == 2 and .summary.micro_dropped == 1 and .summary.dup_dropped == 1 and .summary.expired_dropped == 1 and (.summary.archived | length > 0)' >/dev/null

# Verify header + 3 clean rows (including failure sample & quoted ASN)
[ "$(wc -l < "$TEST_CSV" | tr -d '[:space:]')" -eq 4 ]
grep -q 'fail.example.com' "$TEST_CSV"
grep -q 'dl.example.com' "$TEST_CSV"
grep -q 'video.example.com' "$TEST_CSV"
! grep -q 'dns.google' "$TEST_CSV"
! grep -q 'ping.example.com' "$TEST_CSV"

# Verify gzip archive is readable and matches clean rows
ARCH_FILE="$(ls "${TEST_ARCH}"/smart_weight_*.csv.gz | head -n 1)"
[ "$(gzip -dc "$ARCH_FILE" | wc -l | tr -d '[:space:]')" -eq 4 ]

echo "=== 3. Test reset preserves 40-col header ==="
RST="$(sh "$CSV_SH" reset)"
echo "$RST"
echo "$RST" | jq -e '.status == "ok"' >/dev/null
[ "$(wc -l < "$TEST_CSV" | tr -d '[:space:]')" -eq 1 ]
grep -q '^success,failure,' "$TEST_CSV"

echo "ALL mt_smart_csv.sh UNIT TESTS PASSED!"
