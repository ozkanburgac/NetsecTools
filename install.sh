#!/bin/bash

# Exit on any error
set -e

# Ensure script is run as root
if [ "$EUID" -ne 0 ]; then
  echo "❌ Please run as root (e.g., sudo bash ./install.sh)"
  exit 1
fi

echo "=================================================================="
echo "🚀 Starting NetSec Tool Installation on Ubuntu"
echo "=================================================================="

# Update package lists
echo "📦 Updating package lists..."
apt-get update

# Install required system dependencies
echo "🛠️ Installing system dependencies (nmap, dnsutils, iputils-ping, curl, iperf, iperf3, unzip, puppeteer deps)..."
apt-get install -y curl nmap dnsutils iputils-ping build-essential iperf iperf3 unzip zip \
  libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 \
  libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2

# Install Node.js 20.x if not installed or version is too old
NODE_VERSION=$(node -v 2>/dev/null | cut -d'v' -f2 | cut -d'.' -f1 || echo "0")
if [ "$NODE_VERSION" -lt 20 ]; then
  echo "🟢 Installing Node.js 20.x..."
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
else
  echo "🟢 Node.js is already installed (v$NODE_VERSION.x)"
fi

# Get the absolute path of the current directory
APP_DIR=$(pwd)

# Install application dependencies
echo "📦 Installing application dependencies..."
npm install

# Build the application
echo "🏗️ Building the application..."
npm run build

# Create uploads directory
echo "📁 Creating uploads directory..."
mkdir -p "$APP_DIR/uploads"
chmod 777 "$APP_DIR/uploads"

# Create the systemd service file
echo "⚙️ Setting up systemd service..."
cat > /etc/systemd/system/netsec-tool.service << EOF
[Unit]
Description=NetSec Tool Web Application
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/npm run start
Restart=on-failure
RestartSec=5
Environment=NODE_ENV=production
Environment=PORT=3000
EnvironmentFile=-${APP_DIR}/.env

[Install]
WantedBy=multi-user.target
EOF

# Reload systemd and enable/start the service
echo "🔄 Reloading systemd and starting service..."
systemctl daemon-reload
systemctl enable netsec-tool
systemctl restart netsec-tool

echo "=================================================================="
echo "✅ Installation complete!"
echo "=================================================================="
echo "🌐 The service is now running on port 3000."
echo "   Access it at: http://<your-server-ip>:3000"
echo ""
echo "📊 You can check the status with:"
echo "   sudo systemctl status netsec-tool"
echo ""
echo "📜 To view logs, use:"
echo "   sudo journalctl -u netsec-tool -f"
echo "=================================================================="
