#!/bin/bash
# Quick Start Script for TACACS+ Server
set -euo pipefail
cd "$(dirname "$0")"

echo "=========================================="
echo "TACACS+ Server Quick Start"
echo "=========================================="
echo ""

# Check if config.ini exists
if [ ! -f "config.ini" ]; then
    echo "❌ config.ini not found!"
    echo "📝 Creating from example..."
    cp config.ini.example config.ini
    echo "✅ config.ini created. Please edit it with your settings:"
    echo "   nano config.ini"
    echo ""
    echo "Required settings:"
    echo "  - TACACS secret_key (must match network devices)"
    echo "  - Active Directory server IP"
    echo "  - AD domain and base_dn"
    echo "  - AD admin group names"
    exit 1
fi

# Catch the common mistake of running with unedited placeholder values
if grep -qE "YOUR_TACACS_SECRET_KEY|YOUR_AD_SERVER_IP|YOUR_DOMAIN|YOUR_ADMIN_GROUP|YOUR_OPERATOR_GROUP" config.ini; then
    echo "❌ config.ini still has placeholder values (YOUR_...)."
    echo "   Edit config.ini with your real settings before starting:"
    echo "   nano config.ini"
    exit 1
fi

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
    echo "✅ Virtual environment created"
fi

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "📥 Installing dependencies..."
pip install -q -r requirements.txt
echo "✅ Dependencies installed"

# Check if running as root or has capabilities
if [ "$EUID" -ne 0 ]; then
    echo ""
    echo "⚠️  Not running as root. Port 49 requires privileges."
    echo ""
    echo "Options:"
    echo "  1. Run with sudo: sudo ./start.sh"
    echo "  2. Grant capability: sudo setcap 'cap_net_bind_service=+ep' \$(which python3)"
    echo ""
    read -p "Continue anyway? (y/n) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

# Start server
echo ""
echo "🚀 Starting TACACS+ server..."
echo "   Listening on port 49"
echo "   Press Ctrl+C to stop"
echo ""
python3 tacacs_server.py
