#!/bin/bash

# Distributed CTF Cracker - Deployment Script
# Deploys worker nodes to remote Debian machines

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${CYAN}"
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║     Distributed CTF Cracker - Deployment Script               ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REMOTE_DIR="/opt/ctf-cracker"
PYTHON_VERSION="python3"

# Parse arguments
COORDINATOR_HOST=""
WORKERS=()
SSH_KEY=""
SSH_USER="root"

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -c, --coordinator HOST    Coordinator IP address"
    echo "  -w, --worker HOST         Worker IP address (can be repeated)"
    echo "  -k, --key PATH            SSH private key path"
    echo "  -u, --user USER           SSH username (default: root)"
    echo "  -h, --help                Show this help"
    echo ""
    echo "Example:"
    echo "  $0 -c 192.168.1.100 -w 192.168.1.101 -w 192.168.1.102 -k ~/.ssh/id_rsa"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        -c|--coordinator)
            COORDINATOR_HOST="$2"
            shift 2
            ;;
        -w|--worker)
            WORKERS+=("$2")
            shift 2
            ;;
        -k|--key)
            SSH_KEY="$2"
            shift 2
            ;;
        -u|--user)
            SSH_USER="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}"
            usage
            exit 1
            ;;
    esac
done

# Validate
if [ -z "$COORDINATOR_HOST" ]; then
    echo -e "${RED}Error: Coordinator host is required${NC}"
    usage
    exit 1
fi

if [ ${#WORKERS[@]} -eq 0 ]; then
    echo -e "${YELLOW}Warning: No workers specified. Deploying coordinator only.${NC}"
fi

SSH_OPTS=""
if [ -n "$SSH_KEY" ]; then
    SSH_OPTS="-i $SSH_KEY"
fi

# Function to deploy to a host
deploy_to_host() {
    local HOST=$1
    local ROLE=$2

    echo -e "${CYAN}[*] Deploying to $HOST ($ROLE)...${NC}"

    # Create remote directory
    echo "    Creating directories..."
    ssh $SSH_OPTS $SSH_USER@$HOST "mkdir -p $REMOTE_DIR"

    # Copy files
    echo "    Copying files..."
    scp $SSH_OPTS -r $SCRIPT_DIR/*.py $SCRIPT_DIR/requirements.txt $SSH_USER@$HOST:$REMOTE_DIR/

    # Install dependencies
    echo "    Installing dependencies..."
    ssh $SSH_OPTS $SSH_USER@$HOST << EOF
        cd $REMOTE_DIR
        apt-get update -qq
        apt-get install -y -qq python3 python3-pip python3-venv libgmp-dev

        # Create virtual environment
        python3 -m venv venv
        source venv/bin/activate

        pip install --quiet --upgrade pip
        pip install --quiet -r requirements.txt

        # Install gmpy2 for faster math
        pip install --quiet gmpy2 || echo "gmpy2 installation failed (optional)"
EOF

    echo -e "${GREEN}    Done!${NC}"
}

# Function to create systemd service
create_service() {
    local HOST=$1
    local ROLE=$2
    local EXTRA_ARGS=$3

    echo -e "${CYAN}[*] Creating systemd service on $HOST...${NC}"

    local SERVICE_NAME="ctf-cracker-$ROLE"
    local SCRIPT_NAME="coordinator.py"
    if [ "$ROLE" == "worker" ]; then
        SCRIPT_NAME="worker.py $EXTRA_ARGS"
    fi

    ssh $SSH_OPTS $SSH_USER@$HOST << EOF
        cat > /etc/systemd/system/$SERVICE_NAME.service << 'EOFSERVICE'
[Unit]
Description=CTF Cracker $ROLE
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=$REMOTE_DIR
ExecStart=$REMOTE_DIR/venv/bin/python $REMOTE_DIR/$SCRIPT_NAME
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOFSERVICE

        systemctl daemon-reload
        systemctl enable $SERVICE_NAME
EOF

    echo -e "${GREEN}    Service created: $SERVICE_NAME${NC}"
}

# Deploy coordinator
echo ""
echo -e "${YELLOW}=== Deploying Coordinator ===${NC}"
deploy_to_host $COORDINATOR_HOST "coordinator"
create_service $COORDINATOR_HOST "coordinator" ""

# Deploy workers
for WORKER in "${WORKERS[@]}"; do
    echo ""
    echo -e "${YELLOW}=== Deploying Worker: $WORKER ===${NC}"
    deploy_to_host $WORKER "worker"
    create_service $WORKER "worker" "--coordinator $COORDINATOR_HOST:5555"
done

# Generate start/stop scripts
echo ""
echo -e "${CYAN}[*] Generating control scripts...${NC}"

cat > $SCRIPT_DIR/start-cluster.sh << EOF
#!/bin/bash
# Start the distributed cluster

echo "Starting coordinator..."
ssh $SSH_OPTS $SSH_USER@$COORDINATOR_HOST "systemctl start ctf-cracker-coordinator"

sleep 2

echo "Starting workers..."
EOF

for WORKER in "${WORKERS[@]}"; do
    echo "ssh $SSH_OPTS $SSH_USER@$WORKER \"systemctl start ctf-cracker-worker\"" >> $SCRIPT_DIR/start-cluster.sh
done

echo 'echo "Cluster started!"' >> $SCRIPT_DIR/start-cluster.sh
chmod +x $SCRIPT_DIR/start-cluster.sh

cat > $SCRIPT_DIR/stop-cluster.sh << EOF
#!/bin/bash
# Stop the distributed cluster

echo "Stopping workers..."
EOF

for WORKER in "${WORKERS[@]}"; do
    echo "ssh $SSH_OPTS $SSH_USER@$WORKER \"systemctl stop ctf-cracker-worker\"" >> $SCRIPT_DIR/stop-cluster.sh
done

cat >> $SCRIPT_DIR/stop-cluster.sh << EOF

echo "Stopping coordinator..."
ssh $SSH_OPTS $SSH_USER@$COORDINATOR_HOST "systemctl stop ctf-cracker-coordinator"

echo "Cluster stopped!"
EOF
chmod +x $SCRIPT_DIR/stop-cluster.sh

cat > $SCRIPT_DIR/cluster-status.sh << EOF
#!/bin/bash
# Check cluster status

echo "=== Coordinator ($COORDINATOR_HOST) ==="
ssh $SSH_OPTS $SSH_USER@$COORDINATOR_HOST "systemctl status ctf-cracker-coordinator --no-pager" 2>/dev/null || echo "Not running"

EOF

for WORKER in "${WORKERS[@]}"; do
    cat >> $SCRIPT_DIR/cluster-status.sh << EOF
echo ""
echo "=== Worker ($WORKER) ==="
ssh $SSH_OPTS $SSH_USER@$WORKER "systemctl status ctf-cracker-worker --no-pager" 2>/dev/null || echo "Not running"

EOF
done
chmod +x $SCRIPT_DIR/cluster-status.sh

# Summary
echo ""
echo -e "${GREEN}╔═══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║                    Deployment Complete!                       ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Coordinator: ${CYAN}$COORDINATOR_HOST${NC}"
echo -e "Workers:     ${CYAN}${WORKERS[*]}${NC}"
echo ""
echo "Control scripts created:"
echo "  ./start-cluster.sh   - Start all nodes"
echo "  ./stop-cluster.sh    - Stop all nodes"
echo "  ./cluster-status.sh  - Check status"
echo ""
echo "To submit a task:"
echo -e "  ${CYAN}python cli.py factor --coordinator $COORDINATOR_HOST:5555 <number>${NC}"
echo ""
