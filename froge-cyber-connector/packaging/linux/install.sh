#!/usr/bin/env bash
set -euo pipefail

# Verified local-source terminal installation for Linux (no unverified curl|sh piping).
INSTALL_DIR="/opt/froge-cyber-connector"
CONFIG_DIR="/etc/froge-connector"
STATE_DIR="/var/lib/froge-connector"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run from terminal with sudo: sudo bash packaging/linux/install.sh"
  exit 1
fi

id -u froge-connector >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin froge-connector
mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}" "${STATE_DIR}"
cp -r src requirements.txt config.example.yaml "${INSTALL_DIR}/"
python3 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

if [[ ! -f "${CONFIG_DIR}/config.yaml" ]]; then
  cp "${INSTALL_DIR}/config.example.yaml" "${CONFIG_DIR}/config.yaml"
  chmod 640 "${CONFIG_DIR}/config.yaml"
fi

chown -R froge-connector:froge-connector "${STATE_DIR}" "${CONFIG_DIR}"
cp packaging/linux/froge-connector.service /etc/systemd/system/froge-connector.service
systemctl daemon-reload

echo "FROGÉ Cyber Connector installed."
echo "Next steps:"
echo "  1. Edit ${CONFIG_DIR}/config.yaml with your backend_url and organization_id."
echo "  2. Enroll: sudo -u froge-connector ${INSTALL_DIR}/.venv/bin/python -m src.main enroll --config ${CONFIG_DIR}/config.yaml --token <SINGLE_USE_TOKEN>"
echo "  3. Start:  sudo systemctl enable --now froge-connector"
