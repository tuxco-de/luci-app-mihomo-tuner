#!/usr/bin/env bash
set -euo pipefail

# One-command pipeline:
# 1) Pull denoised Smart weight archives & active CSV from OpenWrt router via SSH
# 2) Train dual-objective LightGBM Model.bin locally using ml/train_smart_gbm.py
# 3) Upload & hot-deploy Model.bin to router via mt_model_mgr.sh (with auto-backup & rollback)
#
# Usage:
#   ./scripts/deploy-model.sh root@192.168.100.1 [--profile dual|download|unlock|balanced] [--min-rows 200]

if [ $# -lt 1 ]; then
    echo "Usage: $0 <user@router-ip> [--profile dual|download|unlock|balanced] [extra train_smart_gbm.py args...]" >&2
    exit 1
fi

ROUTER="$1"
shift

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "=== 1. Pulling Smart weight datasets from ${ROUTER} ==="
mkdir -p "${WORK_DIR}/data"
scp -q "${ROUTER}:/etc/mihomo_tuner/smart_archives/*.csv.gz" "${WORK_DIR}/data/" 2>/dev/null || true
scp -q "${ROUTER}:/etc/openclash/smart_weight_data.csv" "${WORK_DIR}/data/active.csv" 2>/dev/null || true

DATA_FILES=("${WORK_DIR}"/data/*.csv*)
if [ ! -e "${DATA_FILES[0]}" ]; then
    echo "Error: no smart_weight_data.csv or archives found on ${ROUTER}." >&2
    exit 1
fi

echo "=== 2. Training personalized Mihomo Smart Model.bin ==="
MODEL_OUT="${WORK_DIR}/Model.bin"
REPORT_OUT="${WORK_DIR}/model_report.json"

python3 "${ROOT_DIR}/ml/train_smart_gbm.py" \
    --input "${WORK_DIR}/data/*" \
    --output "${MODEL_OUT}" \
    --report "${REPORT_OUT}" \
    "$@"

echo "=== 3. Uploading & hot-reloading Model.bin on ${ROUTER} ==="
scp -q "${MODEL_OUT}" "${ROUTER}:/tmp/Model_candidate.bin"
ssh "${ROUTER}" '/bin/sh /usr/share/mihomo_tuner/mt_model_mgr.sh install_file /tmp/Model_candidate.bin && rm -f /tmp/Model_candidate.bin'
echo "Done! Personalized Model.bin is live on ${ROUTER}."
