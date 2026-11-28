#!/bin/bash

# Exit on error
set -e

echo "Packaging NetSec Tool..."

# Define the package name
PACKAGE_NAME="netsec-tool"
ARCHIVE_NAME="${PACKAGE_NAME}.zip"

# Remove existing archive if it exists
if [ -f "$ARCHIVE_NAME" ]; then
  rm "$ARCHIVE_NAME"
fi

# Create the zip archive, excluding unnecessary files and directories
zip -r "$ARCHIVE_NAME" . \
  -x "node_modules/*" \
  -x ".git/*" \
  -x "dist/*" \
  -x "uploads/*" \
  -x ".env" \
  -x "*.zip" \
  -x "*.tar.gz"

echo ""
echo "=================================================================="
echo "✅ Packaging complete: $ARCHIVE_NAME"
echo "=================================================================="
echo "To install on your Ubuntu server:"
echo "1. Copy $ARCHIVE_NAME to your server (e.g., using scp)"
echo "   scp $ARCHIVE_NAME user@your-server-ip:~/"
echo ""
echo "2. On the server, extract the archive:"
echo "   sudo unzip $ARCHIVE_NAME -d /opt/netsec-tool"
echo "   (You may need to install unzip first: sudo apt-get install unzip)"
echo ""
echo "3. (Optional) Create a .env file in /opt/netsec-tool with your API keys:"
echo "   SHODAN_API_KEY=your_key"
echo "   VT_API_KEY=your_key"
echo "   WPSCAN_API_KEY=your_key"
echo ""
echo "4. Run the installation script:"
echo "   cd /opt/netsec-tool"
echo "   sudo bash ./install.sh"
echo "=================================================================="
