#!/bin/bash
# Installs open-tacacs as a systemd service.
# Run from the project directory after config.ini is set up and tested manually.
set -euo pipefail
cd "$(dirname "$0")"

INSTALL_DIR="/opt/open-tacacs"
SERVICE_NAME="tacacs"
SERVICE_USER="tacacs"

if [ "$EUID" -ne 0 ]; then
    echo "This script must be run as root (it writes to /opt and /etc/systemd)."
    echo "Try: sudo ./install-service.sh"
    exit 1
fi

if [ ! -f "config.ini" ]; then
    echo "❌ config.ini not found. Run ./start.sh once to test the server manually first."
    exit 1
fi

echo "==> Creating dedicated service user '$SERVICE_USER' (if needed)"
id -u "$SERVICE_USER" &>/dev/null || useradd -r -s /bin/false "$SERVICE_USER"

echo "==> Installing to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
cp -r tacacs_server.py config.ini requirements.txt "$INSTALL_DIR/"

echo "==> Setting up virtual environment"
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"

echo "==> Setting ownership and permissions"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
chmod 600 "$INSTALL_DIR/config.ini"

echo "==> Installing systemd unit"
sed \
    -e "s|/usr/bin/python3 /opt/open-tacacs/tacacs_server.py|$INSTALL_DIR/venv/bin/python3 $INSTALL_DIR/tacacs_server.py|" \
    -e "s|WorkingDirectory=/opt/open-tacacs|WorkingDirectory=$INSTALL_DIR|" \
    tacacs.service.example > "/etc/systemd/system/${SERVICE_NAME}.service"

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl start "$SERVICE_NAME"

echo ""
echo "✅ open-tacacs installed and started as systemd service '$SERVICE_NAME'"
echo "   Status:  systemctl status $SERVICE_NAME"
echo "   Logs:    journalctl -u $SERVICE_NAME -f"
