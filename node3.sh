
set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}🔐 Node 3 (Third Validator) with Real EVM Tracing${NC}"

read_private_key() {
    echo -e "${YELLOW}🔑 Enter Node 3 validator private key (input will be hidden):${NC}"
    echo -e "${YELLOW}Expected address: 0x5282C3a2a4D83Da16deC0b85a7b3604D46b00238${NC}"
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
    
    echo -e "${GREEN}🚀 Starting Node 3 (Third Validator)...${NC}"
    echo -e "${YELLOW}This node needs to be voted by existing validators first${NC}"

    export VALIDATOR_PRIVATE_KEY="$private_key"
    export ENABLE_REAL_TRACING=true
    export RPC_ENDPOINT="http://localhost:8565"

    ./build/bin/geth --datadir ~/ethereum/node3 \
    --networkid 8386 \
    --port 30307 \
    --http --http.addr "0.0.0.0" --http.port 8565 \
    --http.api "eth,net,web3,debug" \
    --http.corsdomain "*" \
    --ws --ws.addr "0.0.0.0" --ws.port 8566 \
    --ws.api "eth,net,web3,debug" \
    --authrpc.port 8562 \
    --mine \
    --miner.etherbase "0x5282C3a2a4D83Da16deC0b85a7b3604D46b00238" \
    --maxpeers 10 \
    --verbosity 3 \
    --gcmode "archive" \
    --cache 1024 \
    --bootnodes "enode://b5d3da914bcc3c490f3dd4955581a1b284a4312d674f187f2b8341e34d55b21873696d68137407cc4e3cff4584206194cd044d1f042b3adc9b145c936d14ee95@127.0.0.1:30306" \
    --miner.gasprice "10000000000" \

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

echo -e "${YELLOW}🛡️ Node 3 (Third Validator):${NC}"
echo -e "- Address: 0x5282C3a2a4D83Da16deC0b85a7b3604D46b00238"
echo -e "- HTTP Port: 8565" 
echo -e "- WS Port: 8566"
echo -e "- Needs voting to mine"
echo -e "- Real EVM Tracing: ENABLED"
echo

if read_private_key; then
    echo -e "${GREEN}🎯 Starting Third Node...${NC}"
    start_geth_secure "$PRIVATE_KEY"
    unset PRIVATE_KEY
else
    echo -e "${RED}❌ Failed to read valid private key${NC}"
    exit 1
fi