#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/vps-radar"
APP_USER="vpsradar"
APP_GROUP="vpsradar"
SERVICE_NAME="vps-radar.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 权限运行: sudo bash install.sh"
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "未找到 python3，请先安装 Python 3.9+"
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 9):
    print(f"Python 版本过低: {sys.version.split()[0]}，需要 3.9+")
    sys.exit(1)
print(f"检测到 Python {sys.version.split()[0]}")
PY

NOLOGIN_SHELL="/usr/sbin/nologin"
if [[ ! -x "${NOLOGIN_SHELL}" ]]; then
  if [[ -x "/sbin/nologin" ]]; then
    NOLOGIN_SHELL="/sbin/nologin"
  else
    NOLOGIN_SHELL="/bin/false"
  fi
fi

if ! getent group "${APP_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${APP_GROUP}"
fi

if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --gid "${APP_GROUP}" --shell "${NOLOGIN_SHELL}" "${APP_USER}"
  echo "已创建无登录系统用户: ${APP_USER}"
fi

mkdir -p "${APP_DIR}/data"

REQUIRED_FILES=(
  "redact.py"
  "config.example.json"
  "db.py"
  "scorer.py"
  "collectors.py"
  "probe.py"
  "notifier.py"
  "web.py"
  "main.py"
  "x_worker.js"
  "github-actions-relay.yml"
  "vps-radar.service"
)

for f in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${SCRIPT_DIR}/${f}" ]]; then
    echo "缺少必需文件: ${SCRIPT_DIR}/${f}"
    exit 1
  fi
done

for f in redact.py db.py scorer.py collectors.py probe.py notifier.py web.py main.py x_worker.js github-actions-relay.yml config.example.json; do
  install -m 644 "${SCRIPT_DIR}/${f}" "${APP_DIR}/${f}"
done

if [[ -f "${SCRIPT_DIR}/test_vps_radar.py" ]]; then
  install -m 644 "${SCRIPT_DIR}/test_vps_radar.py" "${APP_DIR}/test_vps_radar.py"
fi

CREATED_CONFIG=0
if [[ ! -f "${APP_DIR}/config.json" ]]; then
  cp "${APP_DIR}/config.example.json" "${APP_DIR}/config.json"
  CREATED_CONFIG=1

  python3 - "${APP_DIR}/config.json" <<'PY'
import json, secrets, sys
cfg_path = sys.argv[1]
with open(cfg_path, "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
cfg["database_path"] = "/opt/vps-radar/data/radar.db"
cfg["web"]["access_token"] = secrets.token_urlsafe(24)
cfg["ingest_secret"] = secrets.token_urlsafe(24)
with open(cfg_path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
print("WEB_TOKEN=" + cfg["web"]["access_token"])
print("INGEST_SECRET=" + cfg["ingest_secret"])
PY
fi

chown -R "${APP_USER}:${APP_GROUP}" "${APP_DIR}"
chmod 750 "${APP_DIR}" "${APP_DIR}/data"
chmod 600 "${APP_DIR}/config.json"

install -m 644 "${SCRIPT_DIR}/${SERVICE_NAME}" "/etc/systemd/system/${SERVICE_NAME}"
systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"

WEB_HOST="$(python3 -c 'import json; c=json.load(open("/opt/vps-radar/config.json")); print(c["web"]["host"])')"
WEB_PORT="$(python3 -c 'import json; c=json.load(open("/opt/vps-radar/config.json")); print(c["web"]["port"])')"

echo "----------------------------------------"
echo "部署完成: ${APP_DIR} (运行用户: ${APP_USER})"
echo "看板地址: http://${WEB_HOST}:${WEB_PORT} (默认仅监听本机，通过反代或 SSH 隧道访问)"
echo "API 鉴权: 仅支持 Cookie 或 Authorization: Bearer <WEB_TOKEN>"
echo "中转模板: ${APP_DIR}/x_worker.js (CF Workers) | ${APP_DIR}/github-actions-relay.yml (GitHub Actions)"
if [[ "${CREATED_CONFIG}" -eq 1 ]]; then
  echo "已生成默认配置: ${APP_DIR}/config.json (权限 600，属主 ${APP_USER}:${APP_GROUP})。"
fi
echo ""
echo "常用运维命令:"
echo "  查看状态: systemctl status ${SERVICE_NAME}"
echo "  实时日志: journalctl -u ${SERVICE_NAME} -f"
echo "  重启服务: systemctl restart ${SERVICE_NAME}"
echo "  内存核查: systemctl show ${SERVICE_NAME} -p MemoryCurrent"
echo "  单轮测试: sudo -u ${APP_USER} python3 ${APP_DIR}/main.py --config ${APP_DIR}/config.json --once"
echo "  运行单测: sudo -u ${APP_USER} python3 -m unittest ${APP_DIR}/test_vps_radar.py -v"
echo "----------------------------------------"
