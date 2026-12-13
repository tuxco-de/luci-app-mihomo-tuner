#!/bin/sh
# Mihomo Smart LightGBM Model.bin inspector, validator, backup/restore & hot-deploy manager

MODEL_FILE="${MT_MODEL_FILE:-/etc/openclash/Model.bin}"
BACKUP_DIR="${MT_MODEL_BACKUP_DIR:-/etc/mihomo_tuner/model_backups}"
LOGFILE="${MT_LOGFILE:-/var/log/mihomo_tuner.log}"
OC_LUA="/usr/share/mihomo_tuner/mt_openclash.lua"
MAIN_SH="/usr/share/mihomo_tuner/mihomo_tuner.sh"
KEEP_BACKUPS=3
MAX_MODEL_BYTES=52428800

log() {
    local msg="[$(date "+%Y-%m-%d %H:%M:%S")] [Model管理] $1"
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

validate_model_file() {
    local f="$1"
    [ -f "$f" ] || { echo "模型文件不存在"; return 1; }

    local sz
    sz=$(file_size_bytes "$f")
    if [ "${sz:-0}" -lt 2048 ]; then
        echo "模型文件过小 (${sz} 字节)，不是有效的 LightGBM 模型"
        return 1
    fi
    if [ "${sz:-0}" -gt "$MAX_MODEL_BYTES" ]; then
        echo "模型文件过大 (${sz} 字节，上限 50 MB)，已拒绝加载"
        return 1
    fi

    local first_line
    first_line=$(head -n 1 "$f" 2>/dev/null | tr -d '\r')
    if [ "$first_line" != "tree" ]; then
        echo "模型文件头非法（首行应为 LightGBM 'tree' 标识）"
        return 1
    fi

    if ! head -n 15 "$f" 2>/dev/null | grep -q '^max_feature_idx=29$'; then
        echo "模型特征维度不匹配（Mihomo Smart 要求 max_feature_idx=29，即 30 维特征）"
        return 1
    fi

    if ! head -n 15 "$f" 2>/dev/null | grep -q '^objective=regression'; then
        echo "模型目标类型不匹配（Mihomo Smart 要求 objective=regression）"
        return 1
    fi

    if ! grep -q '^Tree=0$' "$f" 2>/dev/null; then
        echo "模型中未检测到有效的决策树 (Tree=0)"
        return 1
    fi

    if ! tail -n 120 "$f" 2>/dev/null | grep -q '^\[transforms\]$'; then
        echo "模型缺少 Mihomo 必需的 [transforms] 特征归一化配置段"
        return 1
    fi

    if ! tail -n 120 "$f" 2>/dev/null | grep -q '^transform=true$'; then
        echo "模型 [transforms] 段未启用 transform=true"
        return 1
    fi

    return 0
}

list_backups_json() {
    [ -d "$BACKUP_DIR" ] || { printf '[]'; return; }
    printf '['
    local first=1
    local f
    for f in $(ls -1t "$BACKUP_DIR"/Model_*.bin 2>/dev/null); do
        [ -f "$f" ] || continue
        local bname sz_b sz_mb
        bname=$(basename "$f")
        sz_b=$(file_size_bytes "$f")
        sz_mb=$(awk -v b="$sz_b" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '{"name":"%s","size_mb":%s}' "$(json_escape "$bname")" "$sz_mb"
    done
    printf ']'
}

prune_backups() {
    [ -d "$BACKUP_DIR" ] || return 0
    local idx=0
    local f
    for f in $(ls -1t "$BACKUP_DIR"/Model_*.bin 2>/dev/null); do
        local bname
        bname=$(basename "$f")
        # Never prune the preserved original official backup
        [ "$bname" = "Model_original.bin" ] && continue
        idx=$((idx + 1))
        if [ "$idx" -gt "$KEEP_BACKUPS" ]; then
            rm -f "$f"
        fi
    done
}

backup_current_model() {
    [ -f "$MODEL_FILE" ] || return 0
    mkdir -p "$BACKUP_DIR" 2>/dev/null || true
    if [ ! -f "${BACKUP_DIR}/Model_original.bin" ]; then
        cp -f "$MODEL_FILE" "${BACKUP_DIR}/Model_original.bin"
        return 0
    fi
    local stamp
    stamp=$(date "+%Y%m%d_%H%M%S")
    cp -f "$MODEL_FILE" "${BACKUP_DIR}/Model_${stamp}.bin"
    prune_backups
}

reload_mihomo_model() {
    if [ -x "$MAIN_SH" ]; then
        "$MAIN_SH" oc_flush_smart >/dev/null 2>&1 || true
        "$MAIN_SH" oc_sync >/dev/null 2>&1 || true
    elif [ -f "$OC_LUA" ] && command -v lua >/dev/null 2>&1; then
        lua "$OC_LUA" flush_smart >/dev/null 2>&1 || true
    fi
}

cmd_inspect() {
    local backups_json
    backups_json=$(list_backups_json)

    if [ ! -f "$MODEL_FILE" ]; then
        printf '{"status":"ok","exists":false,"size_mb":0,"trees":0,"train_time":"","profile":"","trainer":"","rmse":"","mae":"","r2":"","data_shape":"","has_transforms":false,"backups":%s}\n' "$backups_json"
        return 0
    fi

    local sz_b sz_mb trees tail_blk
    sz_b=$(file_size_bytes "$MODEL_FILE")
    sz_mb=$(awk -v b="$sz_b" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')
    trees=$(grep -c '^Tree=' "$MODEL_FILE" 2>/dev/null || echo 0)
    tail_blk=$(tail -n 140 "$MODEL_FILE" 2>/dev/null)

    local train_time profile trainer rmse mae r2 data_shape has_tf
    train_time=$(printf '%s\n' "$tail_blk" | awk -F= '/^train_time=/{print $2; exit}' | tr -d '\r')
    profile=$(printf '%s\n' "$tail_blk" | awk -F= '/^profile=/{print $2; exit}' | tr -d '\r')
    trainer=$(printf '%s\n' "$tail_blk" | awk -F= '/^trainer=/{print $2; exit}' | tr -d '\r')
    rmse=$(printf '%s\n' "$tail_blk" | awk -F= '/^rmse=/{print $2; exit}' | tr -d '\r')
    mae=$(printf '%s\n' "$tail_blk" | awk -F= '/^mae=/{print $2; exit}' | tr -d '\r')
    r2=$(printf '%s\n' "$tail_blk" | awk -F= '/^r2=/{print $2; exit}' | tr -d '\r')
    data_shape=$(printf '%s\n' "$tail_blk" | awk -F= '/^data_shape=/{print $2; exit}' | tr -d '\r')
    has_tf="false"
    printf '%s\n' "$tail_blk" | grep -q '^transform=true$' && has_tf="true"

    [ -z "$profile" ] && profile="official"
    [ -z "$trainer" ] && trainer="official-pretrained"

    printf '{"status":"ok","exists":true,"size_mb":%s,"trees":%s,"train_time":"%s","profile":"%s","trainer":"%s","rmse":"%s","mae":"%s","r2":"%s","data_shape":"%s","has_transforms":%s,"backups":%s}\n' \
        "$sz_mb" "$trees" \
        "$(json_escape "$train_time")" \
        "$(json_escape "$profile")" \
        "$(json_escape "$trainer")" \
        "$(json_escape "$rmse")" \
        "$(json_escape "$mae")" \
        "$(json_escape "$r2")" \
        "$(json_escape "$data_shape")" \
        "$has_tf" "$backups_json"
}

cmd_install_file() {
    local src="$1"
    local err
    if ! err=$(validate_model_file "$src"); then
        log "拒绝部署非法模型：${err}"
        printf '{"status":"error","message":"模型校验失败：%s"}\n' "$(json_escape "$err")"
        return 1
    fi

    backup_current_model

    local dst_dir tmp_dst
    dst_dir=$(dirname "$MODEL_FILE")
    mkdir -p "$dst_dir" 2>/dev/null || true
    tmp_dst="${dst_dir}/.Model.bin.tmp.$$"
    cp -f "$src" "$tmp_dst"
    chmod 644 "$tmp_dst" 2>/dev/null || true
    mv -f "$tmp_dst" "$MODEL_FILE"

    reload_mihomo_model

    local sz_b sz_mb trees
    sz_b=$(file_size_bytes "$MODEL_FILE")
    sz_mb=$(awk -v b="$sz_b" 'BEGIN { printf "%.2f", b / (1024 * 1024) }')
    trees=$(grep -c '^Tree=' "$MODEL_FILE" 2>/dev/null || echo 0)

    log "已成功部署新 Model.bin (${sz_mb} MB, ${trees} 棵树)，已自动备份旧模型并触发 Mihomo 热重载"
    printf '{"status":"ok","size_mb":%s,"trees":%s,"message":"新 Model.bin (%s MB, %s 棵树) 校验通过并已热重载生效！"}\n' \
        "$sz_mb" "$trees" "$sz_mb" "$trees"
}

cmd_install_url() {
    local url="$1"
    if ! printf '%s' "$url" | grep -Eq '^https?://[A-Za-z0-9._/:?&#=%+-]+$'; then
        printf '{"status":"error","message":"请输入合法的 http:// 或 https:// 模型下载地址"}\n'
        return 1
    fi

    local tmp_dl="/tmp/.mt_model_dl.$$"
    if ! curl -fsSL --connect-timeout 10 --max-time 90 --max-filesize "$MAX_MODEL_BYTES" -o "$tmp_dl" "$url" 2>/dev/null; then
        rm -f "$tmp_dl"
        log "下载 Model.bin 失败（或超过 50 MB 上限）：${url}"
        printf '{"status":"error","message":"模型下载失败（或文件超过 50 MB 上限），请检查地址或网络连通性"}\n'
        return 1
    fi

    local rc=0
    cmd_install_file "$tmp_dl" || rc=$?
    rm -f "$tmp_dl"
    return "$rc"
}

cmd_restore() {
    local name="${1:-}"
    local target=""

    if [ -n "$name" ]; then
        # Prevent path traversal
        case "$name" in
            */*|*..*)
                printf '{"status":"error","message":"无效的备份文件名"}\n'
                return 1
                ;;
        esac
        target="${BACKUP_DIR}/${name}"
    else
        # Default: restore Model_original.bin if present, else newest backup
        if [ -f "${BACKUP_DIR}/Model_original.bin" ]; then
            target="${BACKUP_DIR}/Model_original.bin"
        else
            target=$(ls -1t "$BACKUP_DIR"/Model_*.bin 2>/dev/null | head -n 1)
        fi
    fi

    if [ -z "$target" ] || [ ! -f "$target" ]; then
        printf '{"status":"error","message":"未找到可回滚的历史模型备份"}\n'
        return 1
    fi

    local err
    if ! err=$(validate_model_file "$target"); then
        printf '{"status":"error","message":"备份模型校验失败：%s"}\n' "$(json_escape "$err")"
        return 1
    fi

    local dst_dir tmp_dst
    dst_dir=$(dirname "$MODEL_FILE")
    tmp_dst="${dst_dir}/.Model.bin.restore.$$"
    cp -f "$target" "$tmp_dst"
    chmod 644 "$tmp_dst" 2>/dev/null || true
    mv -f "$tmp_dst" "$MODEL_FILE"

    reload_mihomo_model

    local bname
    bname=$(basename "$target")
    log "已回滚 Model.bin 至历史备份：${bname}，并刷新 Mihomo Smart 缓存"
    printf '{"status":"ok","restored":"%s","message":"已成功回滚至 %s 并刷新 Mihomo 模型缓存！"}\n' \
        "$(json_escape "$bname")" "$(json_escape "$bname")"
}

case "${1:-}" in
    inspect)      cmd_inspect ;;
    validate)
        err=$(validate_model_file "${2:-}") && printf '{"status":"ok","message":"模型格式校验通过"}\n' || {
            printf '{"status":"error","message":"%s"}\n' "$(json_escape "$err")"
            exit 1
        }
        ;;
    install_file) cmd_install_file "${2:-}" ;;
    install_url)  cmd_install_url "${2:-}" ;;
    restore)      cmd_restore "${2:-}" ;;
    *)
        echo "Usage: $0 {inspect|validate <file>|install_file <file>|install_url <url>|restore [backup_name]}" >&2
        exit 1
        ;;
esac
