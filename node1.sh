

set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}🔐 Node 1 (Primary Validator) with Real EVM Tracing${NC}"


read_private_key() {
    echo -e "${YELLOW}🔑 Enter Node 1 validator private key (input will be hidden):${NC}"
    echo -e "${YELLOW}Expected address: 0xdc2436650c1Ab0767aB0eDc1267a219F54cf7147${NC}"
    echo -n "Private Key: "
    read -s PRIVATE_KEY
    echo
    
    # Validate format
    if [[ ! "$PRIVATE_KEY" =~ ^[a-fA-F0-9]{64}$ ]]; then
        echo -e "${RED}❌ Invalid private key format (must be 64 hex characters)${NC}"
        return 1
    fi
    
    echo -e "${GREEN}✅ Private key format valid${NC}"
    return 0
}

start_geth_secure() {
    local private_key="$1"
    
    echo -e "${GREEN}🚀 Starting Node 1 (Primary Validator) with Real EVM Tracing...${NC}"
    echo -e "${YELLOW}🔍 Real Tracing Features:${NC}"
    echo -e "- Real EVM debug_traceTransaction"
    echo -e "- Cryptographic proof generation"
    echo -e "- Transaction validation on real blockchain"
    echo -e "- Quality-based reputation scoring"
    echo

    export VALIDATOR_PRIVATE_KEY="$private_key"
    export ENABLE_REAL_TRACING=true
    export RPC_ENDPOINT="http://localhost:8545"
    export DEBUG_TRACING=true
    
    echo -e "${GREEN}✅ Real Tracing Environment Set${NC}"
    echo -e "- ENABLE_REAL_TRACING: ${ENABLE_REAL_TRACING}"
    echo -e "- RPC_ENDPOINT: ${RPC_ENDPOINT}"
    echo
    
    # ✅ FIXED: Add debug APIs for Real Tracing
    ./build/bin/geth --datadir ~/ethereum/node1 \
    --networkid 8386 \
    --port 30305 \
    --http --http.addr "0.0.0.0" --http.port 8545 \
    --http.api "eth,net,web3,debug" \
    --http.corsdomain "*" \
    --ws --ws.addr "0.0.0.0" --ws.port 8546 \
    --ws.api "eth,net,web3,debug" \
    --authrpc.port 8551 \
    --mine \
    --miner.etherbase "0xdc2436650c1ab0767ab0edc1267a219f54cf7147" \
    --maxpeers 10 \
    --verbosity 3 \
    --gcmode "archive" \
    --cache 2048 \
    --bootnodes "enode://39faf8b9e96596b7959b9f7e6b57bc086f03f5cae1ec28a0ebec5c3251502a738c068e6d1422d0095478f57102124400fea21e264d4caeb309c4be877dbcbcbd@127.0.0.1:30307" \
    --miner.gasprice "10000000000" 

    # Clear sensitive data
    unset VALIDATOR_PRIVATE_KEY
    unset ENABLE_REAL_TRACING
    unset RPC_ENDPOINT
    unset DEBUG_TRACING
    echo -e "${GREEN}✅ All environment variables cleared${NC}"
}

cleanup() {
    echo -e "\n${YELLOW}🧹 Cleaning up...${NC}"
    unset VALIDATOR_PRIVATE_KEY 2>/dev/null || true
    unset PRIVATE_KEY 2>/dev/null || true
    unset ENABLE_REAL_TRACING 2>/dev/null || true
    unset RPC_ENDPOINT 2>/dev/null || true
    unset DEBUG_TRACING 2>/dev/null || true
    echo -e "${GREEN}✅ All sensitive data cleared${NC}"
}

trap cleanup EXIT INT TERM

echo -e "${YELLOW}🛡️ Node 1 (Primary Validator):${NC}"
echo -e "- Address: 0xdc2436650c1Ab0767aB0eDc1267a219F54cf7147"
echo -e "- HTTP Port: 8545"
echo -e "- WS Port: 8546"
echo -e "- Real EVM Tracing: ENABLED"
echo -e "- Debug APIs: ENABLED"
echo -e "- PoAT APIs: ENABLED"
echo

if read_private_key; then
    echo -e "${GREEN}🎯 Starting Primary Node with Real Tracing...${NC}"
    start_geth_secure "$PRIVATE_KEY"
    unset PRIVATE_KEY
else
    echo -e "${RED}❌ Failed to read valid private key${NC}"
    exit 1
fi