
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== SDN Lab Setup: Ubuntu 24.04 + Python 3.12 + OS-Ken ==="

# Confirm the expected operating system.
if ! grep -q 'VERSION_ID="24.04"' /etc/os-release; then
    echo "ERROR: This script is intended for Ubuntu 24.04 LTS."
    exit 1
fi

# Install Python, the SDN stack, and diagnostic utilities.
sudo apt-get update
sudo apt-get install -y \
    python3 \
    python3-venv \
    python3-pip \
    python3-dev \
    python3-os-ken \
    mininet \
    openvswitch-switch \
    iproute2 \
    iputils-ping \
    net-tools \
    iperf3 \
    tcpdump \
    hping3 \
    curl \
    git \
    nano

# Confirm Python is 3.12.
PYTHON_VERSION="$(python3 --version)"
echo "Detected: $PYTHON_VERSION"

if ! python3 -c \
    'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)'
then
    echo "ERROR: Expected Python 3.12."
    exit 1
fi

# Start Open vSwitch.
sudo systemctl enable --now openvswitch-switch

# Verify required executables.
for cmd in mn ovs-vsctl osken-manager; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: Required command not found: $cmd"
        exit 1
    fi
done

# Verify that the controller package imports correctly.
python3 -c 'from os_ken.base import app_manager; print("OS-Ken Python import: OK")'

# Create a project directory.
mkdir -p "$HOME/sdn-project"

echo
echo "=== Installation verification ==="
python3 --version
mn --version
ovs-vsctl --version | head -n 1
osken-manager --help >/dev/null
echo "OS-Ken controller launcher: OK"
echo
echo "Project directory: $HOME/sdn-project"
echo "Installation completed successfully."
echo
echo "Next: start the controller in this terminal with:"
echo "osken-manager --ofp-tcp-listen-port 6653 os_ken.app.simple_switch_13"
