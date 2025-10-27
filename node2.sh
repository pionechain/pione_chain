
set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}🔐 Node 2 (Secondary Validator) with Real EVM Tracing${NC}"

read_private_key() {
    echo -e "${YELLOW}🔑 Enter Node 2 validator private key (input will be hidden):${NC}"
    echo -e "${YELLOW}Expected address: 0xd8D5C5425487Aa5f06F8D1B865FCf29496d1E9d2${NC}"
    echo -n "Private Key: "
    read -s PRIVATE_KEY
    echo
    
    if [[ ! "$PRIVATE_KEY" =~ ^[a-fA-F0-9]{64}$ ]]; then
        echo -e "${RED}❌ Invalid private key format (must be 64 hex characters)${NC}"
        return 1
    fi
    
    echo -e "${GREEN}✅ Private key format valid${NC}"
    return 0
}

start_geth_secure() {
    local private_key="$1"
    
    echo -e "${GREEN}🚀 Starting Node 2 (Secondary Validator)...${NC}"
    echo -e "${YELLOW}This node needs to be voted by Node 1 first${NC}"

    export VALIDATOR_PRIVATE_KEY="$private_key"
    export ENABLE_REAL_TRACING=true
    export RPC_ENDPOINT="http://localhost:8555"

    ./build/bin/geth --datadir ~/ethereum/node2 \
    --networkid 8386 \
    --port 30306 \
    --http --http.addr "0.0.0.0" --http.port 8555 \
    --http.api "eth,net,web3,debug" \
    --http.corsdomain "*" \
    --ws --ws.addr "0.0.0.0" --ws.port 8556 \
    --ws.api "eth,net,web3,debug" \
    --authrpc.port 8552 \
    --mine \
    --miner.etherbase "0xd8D5C5425487Aa5f06F8D1B865FCf29496d1E9d2" \
    --maxpeers 10 \
    --verbosity 3 \
    --gcmode "archive" \
    --cache 1024 \
    --bootnodes "enode://0857f1b037c7cd6b4e5f5524dfaf3bbc23ef270c89b02ebb97fa99aa170cddfbed3d6cf427eaabb7f33edc64897bc2e087309855d823f6d398bd260f6dba7aa1@127.0.0.1:30305" \
    --miner.gasprice "10000000000" 

    unset VALIDATOR_PRIVATE_KEY
    unset ENABLE_REAL_TRACING
    unset RPC_ENDPOINT
    echo -e "${GREEN}✅ Environment variables cleared${NC}"
}

cleanup() {
    echo -e "\n${YELLOW}🧹 Cleaning up...${NC}"
    unset VALIDATOR_PRIVATE_KEY 2>/dev/null || true
    unset PRIVATE_KEY 2>/dev/null || true
    unset ENABLE_REAL_TRACING 2>/dev/null || true
    unset RPC_ENDPOINT 2>/dev/null || true
    echo -e "${GREEN}✅ All sensitive data cleared${NC}"
}

trap cleanup EXIT INT TERM

echo -e "${YELLOW}🛡️ Node 2 (Secondary Validator):${NC}"
echo -e "- Address: 0xd8D5C5425487Aa5f06F8D1B865FCf29496d1E9d2"
echo -e "- HTTP Port: 8555"
echo -e "- WS Port: 8556"
echo -e "- Needs voting to mine"
echo -e "- Real EVM Tracing: ENABLED"
echo

if read_private_key; then
    echo -e "${GREEN}🎯 Starting Secondary Node...${NC}"
    start_geth_secure "$PRIVATE_KEY"
    unset PRIVATE_KEY
else
    echo -e "${RED}❌ Failed to read valid private key${NC}"
    exit 1
fi