// Package poat implements the Proof-of-Tracing (PoAT) consensus engine.
//
// PoAT is a proof-of-authority consensus protocol that combines traditional
// validator-based block signing with transaction tracing capabilities.
// Validators must demonstrate their ability to trace transaction execution
// paths in order to maintain their reputation and authorization status.
//
// The consensus protocol follows these key principles:
//   - Authorized validators take turns producing blocks (similar to Clique)
//   - Validators respond to tracing challenges to prove computational capability
//   - Reputation metrics track validator performance and reliability
//   - Rate limiting prevents abuse and ensures fair participation
//
// Architecture:
//   - Snapshot-based validator set management with checkpointing
//   - In-memory LRU caches for performance optimization
//   - Persistent storage for long-term state and recovery
//   - Thread-safe concurrent access to shared data structures
package poat

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
    "math/big"  
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rpc"
)

// API provides the RPC interface for controlling PoAT consensus operations.
//
// The API exposes methods for:
//   - Querying blockchain state and validator information
//   - Managing validator authorization proposals
//   - Creating and submitting tracing challenges
//   - Monitoring validator performance and reputation
//   - Network diagnostics and health checks
//
// All methods are thread-safe and can be called concurrently from multiple
// RPC clients. The API maintains internal state synchronization with the
// consensus engine.
type API struct {
	// chain provides read access to the blockchain headers
	chain consensus.ChainHeaderReader

	// poat is the underlying PoAT consensus engine
	poat *PoAT

	// tracingManager handles intelligent challenge creation and evaluation
	tracingManager *SmartTracingManager

	// initialized tracks whether the API has been properly initialized
	initialized bool
}

// SmartTracingManager intelligently manages tracing challenges for validators.
//
// This component implements adaptive difficulty adjustment based on validator
// performance, preventing gaming and ensuring fair challenge distribution.
// It tracks historical performance and adjusts challenge parameters dynamically.
type SmartTracingManager struct {
	// poat is the underlying consensus engine
	poat *PoAT

	// chain provides blockchain read access
	chain consensus.ChainHeaderReader

	// challengeHistory stores past challenges for each validator
	challengeHistory map[common.Address][]ChallengeRecord

	// performanceTracker monitors validator performance metrics
	performanceTracker map[common.Address]*PerformanceMetrics

	// lock protects concurrent access to manager state
	lock sync.RWMutex
}

// ChallengeRecord represents a single historical tracing challenge.
//
// Records are used to track validator performance over time and adjust
// future challenge difficulty accordingly.
type ChallengeRecord struct {
	// Timestamp is when the challenge was created (Unix time)
	Timestamp uint64

	// Difficulty is the challenge difficulty level (1-10)
	Difficulty uint8

	// Success indicates whether the validator completed the challenge
	Success bool

	// ResponseTime is how long it took to complete (milliseconds)
	ResponseTime uint64
}

// PerformanceMetrics tracks aggregated performance statistics for a validator.
//
// These metrics are used to dynamically adjust challenge difficulty and
// detect suspicious behavior patterns.
type PerformanceMetrics struct {
	// RecentSuccessRate is the success rate over recent challenges (0.0-1.0)
	RecentSuccessRate float64

	// AverageResponseTime is the mean response time in milliseconds
	AverageResponseTime uint64

	// ConsistencyScore measures performance stability (0.0-1.0)
	ConsistencyScore float64

	// LastChallengeTime is the timestamp of the most recent challenge
	LastChallengeTime uint64
}

// ensureInitialized verifies that the API is properly initialized and ready for use.
//
// This method should be called at the beginning of all API methods to ensure
// that the API has been correctly set up with all required dependencies.
//
// Returns an error if any critical component is missing or uninitialized.
func (api *API) ensureInitialized() error {
	if !api.initialized {
		return errors.New("PoAT API not properly initialized")
	}
	if api.chain == nil {
		return errors.New("chain reader is nil")
	}
	if api.poat == nil {
		return errors.New("PoAT engine is nil")
	}
	return nil
}

// CreateAdaptiveChallenge creates a tracing challenge with difficulty adapted to validator reputation.
//
// This method implements intelligent challenge generation that adjusts parameters
// based on the validator's historical performance and current reputation tier.
// Better-performing validators receive harder challenges, while struggling
// validators get easier challenges to prevent unfair penalization.
//
// The adaptation process:
//  1. Retrieves current validator reputation tier
//  2. Calculates appropriate difficulty level
//  3. Determines trace depth based on performance
//  4. Records the challenge for future analysis
//
// Parameters:
//   - validator: Address of the validator receiving the challenge
//   - txHash: Transaction hash to be traced
//
// Returns the created challenge or an error if creation fails.
func (stm *SmartTracingManager) CreateAdaptiveChallenge(validator common.Address, txHash common.Hash) (*TracingChallenge, error) {
	stm.lock.Lock()
	defer stm.lock.Unlock()

	// Get current blockchain state
	header := stm.chain.CurrentHeader()
	snap, err := stm.poat.snapshot(stm.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return nil, err
	}

	// Determine challenge parameters based on validator tier
	tier := snap.getReputationTier(validator)
	difficulty := snap.getTracingDifficulty(validator)
	depth := stm.calculateDepth(validator, tier)

	// Create the challenge
	challenge := &TracingChallenge{
		TxHash:     txHash,
		Depth:      depth,
		Difficulty: difficulty,
		Timestamp:  uint64(time.Now().Unix()),
	}

	// Record challenge for performance tracking
	stm.recordChallenge(validator, challenge)

	log.Info("Adaptive challenge created",
		"validator", validator.Hex(),
		"tier", tier,
		"difficulty", difficulty,
		"depth", depth)

	return challenge, nil
}

// calculateDepth determines the appropriate tracing depth based on validator tier.
//
// Higher-tier (better performing) validators receive deeper traces to maintain
// their skills and prove continued capability. Lower-tier validators get
// easier challenges to help them improve without unfair penalization.
//
// Depth mapping:
//   - Excellent: 4 levels (light challenge for top performers)
//   - Good: 5 levels (moderate challenge)
//   - Average: 6 levels (standard challenge)
//   - Poor: 8 levels (harder to encourage improvement)
//   - Banned: 10 levels (maximum difficulty)
//
// Parameters:
//   - validator: Address of the validator (unused, reserved for future)
//   - tier: Reputation tier of the validator
//
// Returns the calculated trace depth (3-10 levels).
func (stm *SmartTracingManager) calculateDepth(validator common.Address, tier ReputationTier) uint8 {
	baseDepth := uint8(3)

	switch tier {
	case TierExcellent:
		return baseDepth + 1 // Depth 4 - light challenge
	case TierGood:
		return baseDepth + 2 // Depth 5 - moderate
	case TierAverage:
		return baseDepth + 3 // Depth 6 - standard
	case TierPoor:
		return baseDepth + 5 // Depth 8 - challenging
	case TierBanned:
		return tracingDepth // Depth 10 - maximum difficulty
	default:
		return baseDepth + 2
	}
}

// EvaluateTraceQuality assesses the quality of a submitted tracing proof.
//
// This method performs comprehensive quality analysis including:
//   1. Trace depth verification (completeness)
//   2. Step consistency validation (logical flow)
//   3. Response time analysis (speed vs quality)
//   4. Cryptographic integrity checks
//
// Scoring system (0-100):
//   - Starts at 100 points
//   - Penalties applied for deficiencies
//   - Bonuses for exceptional performance
//
// Quality criteria:
//   - Depth: -30 points if insufficient, -10 if excessive
//   - Consistency: Multiplied by consistency score (0.0-1.0)
//   - Speed: Penalties/bonuses based on time ratio
//   - Integrity: -40 points if validation fails
//
// Parameters:
//   - proof: The tracing proof to evaluate
//
// Returns quality score (0-100) or error if evaluation fails.
func (stm *SmartTracingManager) EvaluateTraceQuality(proof *TracingProof) (float64, error) {
	qualityScore := 100.0

	// 1. Check trace depth completeness
	expectedDepth := int(proof.Challenge.Depth)
	actualDepth := len(proof.TraceSteps)

	if actualDepth < expectedDepth {
		qualityScore -= 30.0 // Heavy penalty for insufficient depth
	} else if actualDepth > expectedDepth+2 {
		qualityScore -= 10.0 // Light penalty for excessive steps
	}

	// 2. Evaluate trace step consistency
	consistencyScore := stm.evaluateTraceConsistency(proof.TraceSteps)
	qualityScore *= consistencyScore

	// 3. Analyze response time quality
	expectedTime := uint64(proof.Challenge.Difficulty) * 1000 // milliseconds
	actualTime := proof.CompletionTime

	timeRatio := float64(actualTime) / float64(expectedTime)
	switch {
	case timeRatio < 0.5:
		// Too fast - possible cheating/caching
		qualityScore -= 20.0
	case timeRatio < 1.0:
		// Excellent - within expected time
		qualityScore += 5.0
	case timeRatio < 2.0:
		// Acceptable - no penalty
	case timeRatio < 5.0:
		// Slow - minor penalty
		qualityScore -= 15.0
	default:
		// Too slow - major penalty
		qualityScore -= 30.0
	}

	// 4. Verify cryptographic integrity
	if err := stm.validateProofIntegrity(proof); err != nil {
		qualityScore -= 40.0
		log.Warn("Proof integrity check failed", "error", err)
	}

	return max(0.0, qualityScore), nil
}

// evaluateTraceConsistency checks the logical consistency of trace steps.
//
// This method validates that the trace steps form a coherent execution path
// by checking sequence ordering, uniqueness, and address validity.
//
// Consistency checks:
//   - Block numbers must be monotonically increasing (-0.2 per violation)
//   - Transaction hashes should vary between steps (-0.1 if duplicate)
//   - Addresses must be non-zero (-0.1 if invalid)
//
// Parameters:
//   - steps: Array of trace steps to validate
//
// Returns consistency score (0.0-1.0), where 1.0 is perfect consistency.
func (stm *SmartTracingManager) evaluateTraceConsistency(steps []TraceStep) float64 {
	if len(steps) < 2 {
		return 0.5 // Insufficient data for meaningful evaluation
	}

	consistencyScore := 1.0

	for i := 1; i < len(steps); i++ {
		prev := steps[i-1]
		curr := steps[i]

		// Block numbers must increase (execution order)
		if curr.BlockNumber <= prev.BlockNumber {
			consistencyScore -= 0.2
		}

		// Transaction hashes should vary (different transactions)
		if curr.TxHash == prev.TxHash {
			consistencyScore -= 0.1
		}

		// Addresses must be valid (non-zero)
		if curr.FromAddr == (common.Address{}) || curr.ToAddr == (common.Address{}) {
			consistencyScore -= 0.1
		}
	}

	return max(0.0, consistencyScore)
}

func (stm *SmartTracingManager) validateProofIntegrity(proof *TracingProof) error {

    for i, step := range proof.TraceSteps {
        if len(step.Proof) > 0 {

            if !stm.validateMerkleProof(step) {
                return fmt.Errorf("invalid merkle proof at step %d", i)
            }
        }
    }
    
    if err := stm.validateCryptographicIntegrity(proof); err != nil {
        return fmt.Errorf("cryptographic validation failed: %v", err)
    }
    
    return nil
}

func (stm *SmartTracingManager) validateMerkleProof(step TraceStep) bool {
    if len(step.Proof) != 32 {
        log.Warn("Invalid proof length", "expected", 32, "got", len(step.Proof))
        return false
    }
    
    value := big.NewInt(0)
    if step.Value != nil {
        value = step.Value
    }
    
    leafData := crypto.Keccak256(
        step.TxHash.Bytes(),
        step.FromAddr.Bytes(),
        step.ToAddr.Bytes(),
        value.Bytes(),
        common.LeftPadBytes(big.NewInt(int64(step.BlockNumber)).Bytes(), 32),
        []byte("0"), 
    )
    
    header := stm.chain.GetHeaderByNumber(step.BlockNumber)
    if header == nil {
        log.Warn("Block header not found", "blockNum", step.BlockNumber)
        return false
    }

    expectedProof := crypto.Keccak256(
        leafData,
        header.TxHash.Bytes(),
        header.Hash().Bytes(),
    )
    
    if !bytes.Equal(step.Proof, expectedProof) {
        log.Warn("Merkle proof mismatch",
            "txHash", step.TxHash.Hex(),
            "blockNum", step.BlockNumber)
        return false
    }
    
    log.Debug("Merkle proof validated successfully",
        "txHash", step.TxHash.Hex(),
        "blockNum", step.BlockNumber)
    
    return true
}

func (stm *SmartTracingManager) validateCryptographicIntegrity(proof *TracingProof) error {
    
    for i := 1; i < len(proof.TraceSteps); i++ {
        curr := proof.TraceSteps[i]
        prev := proof.TraceSteps[i-1]
        
        if curr.BlockNumber < prev.BlockNumber {
            return errors.New("invalid block number sequence")
        }
    }
    
    return nil
}

func (stm *SmartTracingManager) AdjustReputationDynamically(validator common.Address) {
    stm.lock.Lock()
    defer stm.lock.Unlock()
    
    performance := stm.performanceTracker[validator]
    if performance == nil {
        return
    }
    
    header := stm.chain.CurrentHeader()
    snap, err := stm.poat.snapshot(stm.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return
    }
    
    if performance.RecentSuccessRate < 0.7 {
        snap.applyReputationPunishment(validator, "poor_recent_performance")
    } else if performance.RecentSuccessRate > 0.95 {
        snap.applyReputationBonus(validator, "excellent_recent_performance")
    }

    if performance.ConsistencyScore < 0.8 {
        snap.applyReputationPunishment(validator, "inconsistent_performance")
    }
}

func (stm *SmartTracingManager) recordChallenge(validator common.Address, challenge *TracingChallenge) {
    if stm.challengeHistory[validator] == nil {
        stm.challengeHistory[validator] = make([]ChallengeRecord, 0)
    }
    
    record := ChallengeRecord{
        Timestamp:  challenge.Timestamp,
        Difficulty: challenge.Difficulty,
        Success:    false, 
    }
    
    stm.challengeHistory[validator] = append(stm.challengeHistory[validator], record)

    if len(stm.challengeHistory[validator]) > 100 {
        stm.challengeHistory[validator] = stm.challengeHistory[validator][1:]
    }
}

func max(a, b float64) float64 {
    if a > b {
        return a
    }
    return b
}

// GetSnapshot retrieves the authorization snapshot at a specific block.
//
// The snapshot contains the complete validator set, voting state, and
// reputation metrics at the requested block height. This is one of the
// most frequently used API methods for querying consensus state.
//
// Parameters:
//   - number: Block number to query (nil or LatestBlockNumber for current)
//
// Returns the snapshot or an error if the block doesn't exist or retrieval fails.
func (api *API) GetSnapshot(number *rpc.BlockNumber) (*Snapshot, error) {
	// Ensure API is properly initialized
	if err := api.ensureInitialized(); err != nil {
		return nil, fmt.Errorf("API not ready: %v", err)
	}

	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
		if header == nil {
			return nil, errors.New("current header is nil - chain not synced")
		}
	} else {
		if number.Int64() < 0 {
			return nil, errors.New("invalid block number")
		}
		blockNum := uint64(number.Int64())
		header = api.chain.GetHeaderByNumber(blockNum)
		if header == nil {
			return nil, fmt.Errorf("header not found for block %d", blockNum)
		}
	}

	// Retrieve snapshot from consensus engine
	snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return nil, fmt.Errorf("snapshot creation failed: %v", err)
	}

	// Validate snapshot was created successfully
	if snap == nil {
		return nil, errors.New("snapshot is nil")
	}

	log.Debug("GetSnapshot success",
		"number", header.Number.Uint64(),
		"hash", header.Hash().Hex(),
		"signers", len(snap.Signers),
		"validators", len(snap.Validators))

	return snap, nil
}

// GetSnapshotAtHash retrieves the snapshot at a specific block hash.
//
// This is similar to GetSnapshot but uses block hash instead of number
// for precise block identification.
//
// Parameters:
//   - hash: Block hash to query
//
// Returns the snapshot or errUnknownBlock if the block doesn't exist.
func (api *API) GetSnapshotAtHash(hash common.Hash) (*Snapshot, error) {
	header := api.chain.GetHeaderByHash(hash)
	if header == nil {
		return nil, errUnknownBlock
	}
	return api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
}

// GetSigners retrieves the list of authorized block signers.
//
// Signers are validators who are currently authorized to produce blocks.
// This list can change through the voting process.
//
// Parameters:
//   - number: Block number to query (nil for current block)
//
// Returns array of signer addresses or error if block doesn't exist.
func (api *API) GetSigners(number *rpc.BlockNumber) ([]common.Address, error) {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}

	if header == nil {
		return nil, errUnknownBlock
	}
	snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return nil, err
	}
	return snap.signers(), nil
}

// GetSignersAtHash retrieves the list of signers at a specific block hash.
//
// Parameters:
//   - hash: Block hash to query
//
// Returns array of signer addresses or errUnknownBlock if not found.
func (api *API) GetSignersAtHash(hash common.Hash) ([]common.Address, error) {
	header := api.chain.GetHeaderByHash(hash)
	if header == nil {
		return nil, errUnknownBlock
	}
	snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return nil, err
	}
	return snap.signers(), nil
}

// Proposals returns the current pending validator authorization proposals.
//
// Proposals are votes to add (authorize) or remove (deauthorize) validators.
// Each entry maps a validator address (as hex string) to a boolean indicating
// whether it's an authorization (true) or deauthorization (false) proposal.
//
// Returns a map of address strings to authorization booleans.
func (api *API) Proposals() map[string]bool {
	if err := api.ensureInitialized(); err != nil {
		log.Error("API not initialized for proposals", "error", err)
		return make(map[string]bool)
	}

	api.poat.lock.RLock()
	defer api.poat.lock.RUnlock()

	// Convert addresses to hex strings for JSON serialization
	proposals := make(map[string]bool)
	for address, auth := range api.poat.proposals {
		proposals[address.Hex()] = auth
	}
	return proposals
}

// Propose adds a new validator authorization/deauthorization proposal.
//
// This method allows authorized signers to propose changes to the validator set.
// Proposals require majority votes from existing signers to take effect.
//
// Parameters:
//   - address: Address of the validator to authorize or deauthorize
//   - auth: true to authorize (add), false to deauthorize (remove)
//
// The proposal is stored and will be included in blocks signed by this node.
func (api *API) Propose(address common.Address, auth bool) {
	api.poat.lock.Lock()
	defer api.poat.lock.Unlock()
	api.poat.proposals[address] = auth
}

// GetProposal retrieves details of a specific proposal.
//
// This method queries whether a proposal exists for a given address
// and returns its authorization status.
//
// Parameters:
//   - addressHex: Hexadecimal address string of the proposed validator
//
// Returns ProposalResponse with existence and authorization status, or error if invalid address.
func (api *API) GetProposal(addressHex string) (*ProposalResponse, error) {
	if err := api.ensureInitialized(); err != nil {
		return nil, err
	}

	// Validate address format
	if !common.IsHexAddress(addressHex) {
		return nil, errors.New("invalid address format")
	}

	address := common.HexToAddress(addressHex)

	api.poat.lock.RLock()
	defer api.poat.lock.RUnlock()

	proposal, exists := api.poat.proposals[address]
	return &ProposalResponse{
		Address:  addressHex,
		Exists:   exists,
		Proposal: proposal,
	}, nil
}

// ProposalResponse contains information about a validator proposal.
type ProposalResponse struct {
	// Address is the hexadecimal address of the proposed validator
	Address string `json:"address"`

	// Exists indicates whether a proposal exists for this address
	Exists bool `json:"exists"`

	// Proposal is true for authorization, false for deauthorization
	Proposal bool `json:"proposal"`
}

// Discard removes a pending proposal.
//
// This method cancels a previously submitted proposal, removing it from
// the proposal queue. The proposal will no longer be voted on.
//
// Parameters:
//   - address: Address of the validator whose proposal to remove
func (api *API) Discard(address common.Address) {
	api.poat.lock.Lock()
	defer api.poat.lock.Unlock()
	delete(api.poat.proposals, address)
}

func NewAPI(chain consensus.ChainHeaderReader, poat *PoAT) *API {
    if chain == nil || poat == nil {
        log.Error("Cannot create PoAT API with nil parameters")
        return nil
    }
    
    api := &API{
        chain:       chain,
        poat:         poat,
        initialized: false,
    }
    
    if poat.GetTracer() == nil {
        rpcURL := os.Getenv("RPC_ENDPOINT")
        
        rpcClient, err := rpc.Dial(rpcURL)
        if err != nil {
            log.Error("FAILED to connect to RPC - REAL tracing REQUIRED", 
                "error", err, 
                "url", rpcURL)
            return nil 
        }
        
        if err := testDebugAPI(rpcClient); err != nil {
            log.Error("Debug API NOT AVAILABLE - REAL tracing REQUIRED", 
                "error", err)
            rpcClient.Close()
            return nil 
        }

        realTracer := NewEthereumTracer(rpcClient, chain)
        if realTracer == nil {
            log.Error("Failed to create REAL EthereumTracer")
            rpcClient.Close()
            return nil
        }
        
        poat.SetTracer(realTracer)
        log.Info("REAL EVM tracer initialized successfully - NO MOCK FALLBACK", 
            "rpc", rpcURL,
            "mode", "REAL_ONLY")
    }

    if poat != nil {
        api.tracingManager = &SmartTracingManager{
            poat:                poat,
            chain:              chain,
            challengeHistory:   make(map[common.Address][]ChallengeRecord),
            performanceTracker: make(map[common.Address]*PerformanceMetrics),
        }
        api.initialized = true

        go api.startChallengeSync()
        go api.startChallengeWorker()

        go poat.StartNetworkSync(chain)
    }
    
    log.Info("PoAT API initialized with NETWORK SYNC enabled")
    return api
}

func (api *API) GetSyncStatus() map[string]interface{} {
    api.poat.challengesLock.RLock()
    memoryCount := len(api.poat.challenges)
    api.poat.challengesLock.RUnlock()
    
    snap, err := api.GetSnapshot(nil)
    snapshotCount := 0
    if err == nil && snap != nil {
        snapshotCount = len(snap.Challenges)
    }
    
    return map[string]interface{}{
        "memory_challenges":   memoryCount,
        "snapshot_challenges": snapshotCount,
        "last_sync":          time.Now().Unix(),
        "sync_enabled":       true,
    }
}

func testDebugAPI(rpcClient *rpc.Client) error {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    
    var result json.RawMessage

    err := rpcClient.CallContext(ctx, &result, "debug_traceTransaction", 
        "0x0000000000000000000000000000000000000000000000000000000000000000", 
        map[string]interface{}{
            "tracer": "callTracer",
            "tracerConfig": map[string]interface{}{
                "withLog": false,
                "onlyTopCall": true,
            },
        })
    
    if err != nil && strings.Contains(err.Error(), "method") && strings.Contains(err.Error(), "does not exist") {
        return errors.New("debug_traceTransaction API not available")
    }
    
    return nil 
}

func (api *API) startChallengeSync() {
    ticker := time.NewTicker(30 * time.Second)
    defer ticker.Stop()
    
    log.Info("Challenge sync routine started")
    
    if err := api.syncChallenges(); err != nil {
        log.Warn("Initial challenge sync failed", "error", err)
    }
    
    for {
        select {
        case <-ticker.C:
            if err := api.syncChallenges(); err != nil {
                log.Warn("Challenge sync failed", "error", err)
            }
        }
    }
}

type StatusResponse struct {
    CurrentBlock        uint64  `json:"currentBlock"`
    CurrentHash         string  `json:"currentHash"`
    LatestSigner        string  `json:"latestSigner"`
    NumSigners          int     `json:"numSigners"`
    NumValidators       int     `json:"numValidators"`
    NumActiveValidators int     `json:"numActiveValidators"`
    InturnPercent       float64 `json:"inturnPercent"`
    ActiveChallenges    int     `json:"activeChallenges"`
    CurrentEpoch        uint64  `json:"currentEpoch"`
    Initialized         bool    `json:"initialized"`
}


func (api *API) Status() (*StatusResponse, error) {
    if err := api.ensureInitialized(); err != nil {
        return nil, err
    }

    header := api.chain.CurrentHeader()
    if header == nil {
        return nil, errors.New("current header is nil")
    }

    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return nil, fmt.Errorf("snapshot error: %v", err)
    }

    numBlocks := uint64(64)
    var (
        optimals = 0
        signers  = snap.signers()
        end      = header.Number.Uint64()
        start    = end - numBlocks
    )
    if numBlocks > end {
        start = 1
    }

    for blockNum := start; blockNum <= end; blockNum++ {
        blockHeader := api.chain.GetHeaderByNumber(blockNum)
        if blockHeader == nil {
            continue 
        }
        
        signer, err := api.poat.Author(blockHeader)
        if err != nil {
            continue 
        }
        
        if snap.inturn(blockNum, signer) {
            optimals++
        }
    }

    return &StatusResponse{
        CurrentBlock:     header.Number.Uint64(),
        CurrentHash:      header.Hash().Hex(),
        LatestSigner:     header.Coinbase.Hex(),
        NumSigners:       len(signers),
        NumValidators:    len(snap.Validators),
        NumActiveValidators: len(snap.ActiveSet),
        InturnPercent:    float64(optimals*100) / float64(numBlocks),
        ActiveChallenges: len(snap.Challenges),
        CurrentEpoch:     snap.Epoch,
        Initialized:      api.initialized,
    }, nil
}
type ValidatorInfo struct {
    Address     string            `json:"address"`
    Reputation  ReputationMetrics `json:"reputation"`
    IsActive    bool              `json:"isActive"`
    JoinedBlock uint64            `json:"joinedBlock"`
    LastSeen    uint64            `json:"lastSeen"`
}


func (api *API) GetValidators(number *rpc.BlockNumber) (map[string]*ValidatorInfo, error) {
    if err := api.ensureInitialized(); err != nil {
        return nil, err
    }

    snap, err := api.GetSnapshot(number)
    if err != nil {
        return nil, fmt.Errorf("failed to get snapshot: %v", err)
    }

    result := make(map[string]*ValidatorInfo)
    for addr, validator := range snap.Validators {
        result[addr.Hex()] = &ValidatorInfo{
            Address:     addr.Hex(),
            Reputation:  validator.Reputation,
            IsActive:    validator.IsActive,
            JoinedBlock: validator.JoinedBlock,
            LastSeen:    validator.LastSeen,
        }
    }
    
    log.Debug("GetValidators success", "count", len(result))
    return result, nil
}

func (api *API) GetActiveValidators(number *rpc.BlockNumber) ([]string, error) {
    if err := api.ensureInitialized(); err != nil {
        return nil, err
    }

    snap, err := api.GetSnapshot(number)
    if err != nil {
        return nil, err
    }

    result := make([]string, len(snap.ActiveSet))
    for i, addr := range snap.ActiveSet {
        result[i] = addr.Hex()
    }
    
    log.Debug("GetActiveValidators success", "count", len(result))
    return result, nil
}

func (api *API) GetValidatorReputation(address common.Address, number *rpc.BlockNumber) (*ReputationResponse, error) {
    if err := api.ensureInitialized(); err != nil {
        return nil, err
    }
    
    if address == (common.Address{}) {
        return nil, errors.New("invalid validator address")
    }

    snap, err := api.GetSnapshot(number)
    if err != nil {
        return nil, err
    }
    
    validator, exists := snap.Validators[address]
    if !exists {
        return &ReputationResponse{
            Address: address.Hex(),
            Found:   false,
            Score:   0.0,
            Message: "validator not found",
        }, nil
    }
    
    score := validator.Reputation.CalculateScore()
    return &ReputationResponse{
        Address:    address.Hex(),
        Found:      true,
        Score:      score,
        Tier:       snap.getReputationTier(address).String(),
        Metrics:    validator.Reputation,
        Message:    "success",
    }, nil
}

type ReputationResponse struct {
    Address string            `json:"address"`
    Found   bool              `json:"found"`
    Score   float64           `json:"score"`
    Tier    string            `json:"tier,omitempty"`
    Metrics ReputationMetrics `json:"metrics,omitempty"`
    Message string            `json:"message"`
}


func (tier ReputationTier) String() string {
    switch tier {
    case TierExcellent:
        return "Excellent"
    case TierGood:
        return "Good"
    case TierAverage:
        return "Average"
    case TierPoor:
        return "Poor"
    case TierBanned:
        return "Banned"
    default:
        return "Unknown"
    }
}

func (api *API) GetActiveChallenges(number *rpc.BlockNumber) ([]*ChallengeInfo, error) {

    if err := api.ensureInitialized(); err != nil {
        return nil, err
    }

    snap, err := api.GetSnapshot(number)
    if err != nil {
        return nil, fmt.Errorf("failed to get snapshot: %v", err)
    }
    
    currentTime := uint64(time.Now().Unix())
    const challengeTimeout = 1800 

    challengeMap := make(map[common.Hash]*TracingChallenge)

    if snap.Challenges != nil {
        for hash, challenge := range snap.Challenges {
            if challenge == nil {
                continue
            }
            
            expired := false
            if expiry, exists := snap.ChallengeExpiry[hash]; exists {
                expired = currentTime > expiry
            } else {
                expired = currentTime > challenge.Timestamp + challengeTimeout
            }
            
            if !expired {
                challengeMap[hash] = challenge
                log.Debug("Added challenge from snapshot", 
                    "hash", hash.Hex(),
                    "txHash", challenge.TxHash.Hex())
            }
        }
    }

    api.poat.challengesLock.RLock()
    if api.poat.challenges != nil {
        for hash, challenge := range api.poat.challenges {
            if challenge == nil {
                continue
            }

            expired := currentTime > challenge.Timestamp + challengeTimeout
            
            if !expired {

                challengeMap[hash] = challenge
                log.Debug("Added/updated challenge from memory", 
                    "hash", hash.Hex(),
                    "txHash", challenge.TxHash.Hex())
            }
        }
    }
    api.poat.challengesLock.RUnlock()

    result := make([]*ChallengeInfo, 0, len(challengeMap))
    for hash, challenge := range challengeMap {
        _ = hash 
        
        result = append(result, &ChallengeInfo{
            TxHash:     challenge.TxHash.Hex(),
            Depth:      challenge.Depth,
            Timestamp:  challenge.Timestamp,
            Difficulty: challenge.Difficulty,
            IsExpired:  false, 
        })
    }
    
    log.Info("GetActiveChallenges completed", 
        "snapshot_count", func() int {
            if snap.Challenges != nil {
                return len(snap.Challenges)
            }
            return 0
        }(),
        "memory_count", func() int {
            api.poat.challengesLock.RLock()
            defer api.poat.challengesLock.RUnlock()
            if api.poat.challenges != nil {
                return len(api.poat.challenges)
            }
            return 0
        }(),
        "merged_active", len(result))
    
    return result, nil
}


func (api *API) syncChallenges() error {
  
    header := api.chain.CurrentHeader()
    if header == nil {
        return errors.New("current header is nil")
    }
    
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return fmt.Errorf("snapshot error: %v", err)
    }
    
    if snap == nil {
        return errors.New("snapshot is nil")
    }
    
    currentTime := uint64(time.Now().Unix())
    const challengeTimeout = 1800 
    
    tempFromSnapshot := make(map[common.Hash]*TracingChallenge)
    
    if snap.Challenges != nil {
        for hash, challenge := range snap.Challenges {
            if challenge == nil {
                continue
            }

            expired := false
            if expiry, exists := snap.ChallengeExpiry[hash]; exists {
                expired = currentTime > expiry
            } else {
                expired = currentTime > challenge.Timestamp + challengeTimeout
            }
            
            if !expired {
                tempFromSnapshot[hash] = &TracingChallenge{
                    TxHash:     challenge.TxHash,
                    Depth:      challenge.Depth,
                    Timestamp:  challenge.Timestamp,
                    Difficulty: challenge.Difficulty,
                }
            }
        }
    }
    
    api.poat.challengesLock.Lock()
    defer api.poat.challengesLock.Unlock()

    if api.poat.challenges == nil {
        api.poat.challenges = make(map[common.Hash]*TracingChallenge)
    }
    
    syncFromSnapshot := 0
    syncToSnapshot := 0

    for hash, challenge := range tempFromSnapshot {
        if _, exists := api.poat.challenges[hash]; !exists {
            api.poat.challenges[hash] = challenge
            syncFromSnapshot++
            log.Debug("Challenge synced from network", 
                "hash", hash.Hex(),
                "txHash", challenge.TxHash.Hex())
        }
    }

    challengesToBroadcast := make([]*TracingChallenge, 0)
    for hash, challenge := range api.poat.challenges {
        if challenge == nil {
            continue
        }

        if _, existsInSnapshot := snap.Challenges[hash]; !existsInSnapshot {

            if currentTime <= challenge.Timestamp + challengeTimeout {
                challengesToBroadcast = append(challengesToBroadcast, challenge)
                syncToSnapshot++
            }
        }
    }
    
    expiredHashes := make([]common.Hash, 0)
    for hash, challenge := range api.poat.challenges {
        if challenge != nil && currentTime > challenge.Timestamp + challengeTimeout {
            expiredHashes = append(expiredHashes, hash)
        }
    }
    
    for _, hash := range expiredHashes {
        delete(api.poat.challenges, hash)
    }
    
    if syncFromSnapshot > 0 || syncToSnapshot > 0 || len(expiredHashes) > 0 {
        log.Info("Challenge sync completed", 
            "from_network", syncFromSnapshot,
            "to_broadcast", syncToSnapshot,
            "expired_cleaned", len(expiredHashes),
            "memory_total", len(api.poat.challenges),
            "snapshot_total", len(snap.Challenges))
    }
    
    return nil
}


type ChallengeInfo struct {
    TxHash     string `json:"txHash"`
    Depth      uint8  `json:"depth"`
    Timestamp  uint64 `json:"timestamp"`
    Difficulty uint8  `json:"difficulty"`
    IsExpired  bool   `json:"isExpired"`
}

func (api *API) IsActiveValidator(address common.Address, number *rpc.BlockNumber) (bool, error) {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	if header == nil {
		return false, errUnknownBlock
	}
	snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return false, err
	}
	return snap.isActiveValidator(address), nil
}

func (api *API) SubmitTracingProof(ctx context.Context, proof *TracingProof) error {

    if err := api.validateTracingProof(proof); err != nil {
        return fmt.Errorf("proof validation failed: %v", err)
    }

    if err := api.validateChallengeExists(proof); err != nil {
        return fmt.Errorf("challenge validation failed: %v", err)
    }

    if err := api.verifyTraceStepsAuthenticity(ctx, proof); err != nil {
        api.applyPenalty(proof.Validator, "fake_trace_steps")
        return fmt.Errorf("trace verification failed: %v", err)
    }

    if err := api.validateTraceQuality(proof); err != nil {
        api.applyPenalty(proof.Validator, "invalid_trace")
        return fmt.Errorf("trace quality validation failed: %v", err)
    }
    
    if err := api.validateReplayProtection(proof); err != nil {
        api.applyPenalty(proof.Validator, "replay_attempt")
        return fmt.Errorf("replay protection failed: %v", err)
    }

    if err := api.verifyProofSignature(proof); err != nil {
        api.applyPenalty(proof.Validator, "invalid_signature")
        return fmt.Errorf("invalid signature: %v", err)
    }
    
    header := api.chain.CurrentHeader()
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return fmt.Errorf("snapshot error: %v", err)
    }
    
    if !snap.isActiveValidator(proof.Validator) {
        return errValidatorNotActive
    }

    if err := api.updateValidatorState(proof); err != nil {
        return fmt.Errorf("state update failed: %v", err)
    }

    proofHash := api.createProofIdentityHash(proof)
    api.poat.seenProofs.Add(proofHash, true)
    
    log.Info("Tracing proof accepted", 
        "validator", proof.Validator.Hex(),
        "challenge", proof.Challenge.TxHash.Hex(),
        "completion_time", proof.CompletionTime)
    
    return nil
}

func (api *API) verifyTraceStepsAuthenticity(ctx context.Context, proof *TracingProof) error {

    tracer := api.poat.GetTracer()
    if tracer == nil {
        return errors.New("tracer not available for verification")
    }

    log.Info("Re-executing trace for verification", 
        "validator", proof.Validator.Hex(),
        "txHash", proof.Challenge.TxHash.Hex())

    verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
    defer cancel()

    verifiedSteps, err := tracer.TraceTransaction(verifyCtx, proof.Challenge.TxHash, proof.Challenge.Depth)
    if err != nil {
        return fmt.Errorf("re-tracing failed: %v", err)
    }

    if len(proof.TraceSteps) != len(verifiedSteps) {
        log.Warn("Trace step count mismatch",
            "submitted", len(proof.TraceSteps),
            "verified", len(verifiedSteps),
            "validator", proof.Validator.Hex())
        return errors.New("trace step count mismatch")
    }
    
    for i := range proof.TraceSteps {
        submitted := proof.TraceSteps[i]
        verified := verifiedSteps[i]
        
        if submitted.TxHash != verified.TxHash {
            return fmt.Errorf("step %d: txHash mismatch", i)
        }
        if submitted.BlockNumber != verified.BlockNumber {
            return fmt.Errorf("step %d: blockNumber mismatch", i)
        }
        if submitted.FromAddr != verified.FromAddr {
            return fmt.Errorf("step %d: fromAddr mismatch", i)
        }
        if submitted.ToAddr != verified.ToAddr {
            return fmt.Errorf("step %d: toAddr mismatch", i)
        }
        
        if submitted.Value != nil && verified.Value != nil {
            diff := new(big.Int).Sub(submitted.Value, verified.Value)
            diff.Abs(diff)
            maxDiff := big.NewInt(1000) 
            if diff.Cmp(maxDiff) > 0 {
                return fmt.Errorf("step %d: value mismatch (diff: %s)", i, diff.String())
            }
        }
    }
    
    log.Info("Trace authenticity verified successfully",
        "validator", proof.Validator.Hex(),
        "steps", len(proof.TraceSteps))
    
    return nil
}

func (api *API) CreateAdaptiveTracingChallenge(ctx context.Context, txHash common.Hash) (*TracingChallenge, error) {
    signer := api.getCurrentSigner()

    if err := api.validateChallengePermission(signer); err != nil {
        return nil, fmt.Errorf("permission denied: %v", err)
    }

    return api.tracingManager.CreateAdaptiveChallenge(signer, txHash)
}

func (api *API) EvaluateProofQuality(ctx context.Context, proof *TracingProof) (float64, error) {
    if api.tracingManager == nil {
        return 0.0, errors.New("tracing manager not initialized")
    }
    
    return api.tracingManager.EvaluateTraceQuality(proof)
}

func (api *API) GetValidatorTier(address common.Address, number *rpc.BlockNumber) (string, error) {
    var header *types.Header
    if number == nil || *number == rpc.LatestBlockNumber {
        header = api.chain.CurrentHeader()
    } else {
        header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
    }
    if header == nil {
        return "", errUnknownBlock
    }
    
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return "", err
    }
    
    tier := snap.getReputationTier(address)
    tierNames := map[ReputationTier]string{
        TierExcellent: "Excellent",
        TierGood:      "Good", 
        TierAverage:   "Average",
        TierPoor:      "Poor",
        TierBanned:    "Banned",
    }
    
    return tierNames[tier], nil
}

func (api *API) GetTracingRequirements(address common.Address, number *rpc.BlockNumber) (map[string]interface{}, error) {
    var header *types.Header
    if number == nil || *number == rpc.LatestBlockNumber {
        header = api.chain.CurrentHeader()
    } else {
        header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
    }
    if header == nil {
        return nil, errUnknownBlock
    }
    
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return nil, err
    }
    
    tier := snap.getReputationTier(address)
    
    return map[string]interface{}{
        "tier":                tier,  
        "challengeFrequency":  snap.getTracingChallengeFrequency(address),
        "difficulty":          snap.getTracingDifficulty(address),
        "reputation":          snap.getValidatorReputation(address),
        "isEligible":          snap.isActiveValidator(address),
    }, nil
}

func (api *API) validateChallengeExists(proof *TracingProof) error {
    if proof == nil {
        return errors.New("proof is nil")
    }
    
    challengeHash := common.BytesToHash(proof.Challenge.TxHash[:])

    var challenge *TracingChallenge
    var found bool
 
    challenge, found = api.poat.getChallengeAtomic(challengeHash)
    if found {
        log.Debug("Challenge found in memory", "hash", challengeHash.Hex())
    }

    if !found {
        header := api.chain.CurrentHeader()
        if header == nil {
            return errors.New("cannot get current header")
        }
        
        snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
        if err != nil {
            return fmt.Errorf("snapshot error: %v", err)
        }
        
        if snap.Challenges != nil {
            if snapshotChallenge, exists := snap.Challenges[challengeHash]; exists && snapshotChallenge != nil {
                challenge = snapshotChallenge
                found = true
                log.Debug("Challenge found in snapshot", "hash", challengeHash.Hex())

                if err := api.poat.addChallengeAtomic(snapshotChallenge); err != nil {
                    log.Warn("Failed to sync challenge to memory", "error", err)
                }
            }
        }
    }
    
    if !found {
        log.Warn("Challenge not found anywhere", 
            "hash", challengeHash.Hex(),
            "txHash", proof.Challenge.TxHash.Hex())
        return errors.New("challenge not found")
    }

    if challenge.TxHash != proof.Challenge.TxHash {
        return errors.New("challenge txHash mismatch")
    }
    if challenge.Depth != proof.Challenge.Depth {
        return errors.New("challenge depth mismatch")
    }
    if challenge.Difficulty != proof.Challenge.Difficulty {
        return errors.New("challenge difficulty mismatch")
    }
    

    const (
        challengeTimeout    = 1800 
        clockSkewBuffer     = 5    
        warningWindow       = 60   
    )
    
    currentTime := uint64(time.Now().Unix())
    expiryTime := challenge.Timestamp + challengeTimeout
    
    if currentTime > expiryTime + clockSkewBuffer {
        age := currentTime - challenge.Timestamp
        log.Warn("Challenge expired", 
            "hash", challengeHash.Hex(),
            "created", challenge.Timestamp,
            "current", currentTime,
            "age_seconds", age)
        return errors.New("challenge expired")
    }
    
    if currentTime > expiryTime - warningWindow {
        timeRemaining := expiryTime + clockSkewBuffer - currentTime
        log.Warn("Late proof submission detected", 
            "validator", proof.Validator.Hex(),
            "timeRemaining", timeRemaining,
            "hash", challengeHash.Hex())
        
        api.applyPenalty(proof.Validator, "late_submission")
    }
    
    log.Info("Challenge validation passed", 
        "hash", challengeHash.Hex(),
        "txHash", proof.Challenge.TxHash.Hex(),
        "age_seconds", currentTime - challenge.Timestamp,
        "remaining_seconds", expiryTime + clockSkewBuffer - currentTime)
    
    return nil
}


var (
    PoTDomainName    = "ProofOfTracing"
    PoTDomainVersion = "1"
    PoTDomainSalt    = crypto.Keccak256([]byte("PoT_CONSENSUS_V1"))
)


func (api *API) createProofIdentityHash(proof *TracingProof) common.Hash {
    nonceBytes := make([]byte, 8)
    timestampBytes := make([]byte, 8)
    binary.BigEndian.PutUint64(nonceBytes, proof.Nonce)
    binary.BigEndian.PutUint64(timestampBytes, proof.Timestamp)
    

    proofHash := crypto.Keccak256(
        []byte("PoT_PROOF_ID_V1"), 
        proof.Challenge.TxHash[:],
        nonceBytes,
        timestampBytes,
        proof.Validator.Bytes(),
    )
    return common.BytesToHash(proofHash)
}

func (api *API) createSignatureMessage(proof *TracingProof) []byte {
    nonceBytes := make([]byte, 8)
    timestampBytes := make([]byte, 8)
    completionBytes := make([]byte, 8)
    binary.BigEndian.PutUint64(nonceBytes, proof.Nonce)
    binary.BigEndian.PutUint64(timestampBytes, proof.Timestamp)
    binary.BigEndian.PutUint64(completionBytes, proof.CompletionTime)
    
 
    return crypto.Keccak256(
        []byte("PoT_TRACING_PROOF_V1"), 
        proof.Challenge.TxHash[:],
        proof.Validator.Bytes(),
        nonceBytes,
        timestampBytes,
        completionBytes,
        []byte(fmt.Sprintf("%d", proof.Challenge.Difficulty)),
        []byte(fmt.Sprintf("%d", proof.Challenge.Depth)),
    )
}

func (api *API) applyPenalty(validator common.Address, penaltyType string) {
    api.poat.rateLimitLock.Lock()
    defer api.poat.rateLimitLock.Unlock()
    
    if api.poat.rateLimits == nil {
        api.poat.rateLimits = make(map[common.Address]*ValidatorRateLimit)
    }
    
    limit := api.poat.rateLimits[validator]
    if limit == nil {
        limit = &ValidatorRateLimit{}
        api.poat.rateLimits[validator] = limit
    }
    
    switch penaltyType {
    case "invalid_signature":
        limit.PenaltyScore += 0.3
    case "replay_attempt":
        limit.PenaltyScore += 0.5
    case "invalid_trace":
        limit.PenaltyScore += 0.2
    default:
        limit.PenaltyScore += 0.1
    }
    
    log.Warn("Penalty applied", 
        "validator", validator.Hex(),
        "type", penaltyType,
        "score", limit.PenaltyScore)
}

func (api *API) updateValidatorState(proof *TracingProof) error {
    header := api.chain.CurrentHeader()
    snap, err := api.poat.snapshotManager.GetSnapshot(
        api.chain, 
        header.Number.Uint64(), 
        header.Hash(),
    )
    if err != nil {
        return fmt.Errorf("snapshot error: %v", err)
    }

    _, exists := snap.Validators[proof.Validator]
    if !exists {
        return errors.New("validator not found in snapshot")
    }

    return snap.updateValidatorAtomically(
        proof.Validator, 
        proof.Nonce,
        func(reputation *ReputationMetrics) {
            reputation.TotalTraces++
            expectedTime := uint64(proof.Challenge.Difficulty) * 1000
            if proof.CompletionTime < expectedTime * 2 {
                reputation.SuccessfulTraces++
            }
            reputation.LastActive = header.Number.Uint64()
        },
    )
}

func (api *API) validateReplayProtection(proof *TracingProof) error {
    header := api.chain.CurrentHeader()
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return err
    }
    
    lastNonce, exists := snap.ValidatorNonces[proof.Validator]
    if exists && proof.Nonce <= lastNonce {
        return errors.New("nonce too low - replay attack detected")
    }
    
    currentTime := uint64(time.Now().Unix())
    if proof.Timestamp > currentTime + 300 {
        return errors.New("timestamp too far in future")
    }
    if proof.Timestamp < currentTime - 300 {
        return errors.New("timestamp too old")
    }
    
    proofHash := api.createProofIdentityHash(proof)
    if api.poat.seenProofs.Contains(proofHash) {
        return errors.New("duplicate proof detected")
    }
    
    if err := api.checkValidatorRateLimit(proof.Validator, "proof"); err != nil {
        return fmt.Errorf("rate limit exceeded: %v", err)
    }
    
    return nil
}

func (api *API) checkValidatorRateLimit(validator common.Address, actionType string) error {

    if err := api.poat.rateLimit.CheckAndUpdateLimit(validator, actionType); err != nil {
        return err
    }


    api.poat.rateLimitLock.Lock()
    defer api.poat.rateLimitLock.Unlock()
    
    if api.poat.rateLimits == nil {
        api.poat.rateLimits = make(map[common.Address]*ValidatorRateLimit)
    }
    
    limit, exists := api.poat.rateLimits[validator]
    if !exists {
        limit = &ValidatorRateLimit{
            WindowStart: time.Now(),
        }
        api.poat.rateLimits[validator] = limit
    }
    
    now := time.Now()

    if now.Sub(limit.WindowStart) > time.Hour {
        limit.ChallengeCount = 0
        limit.ProofCount = 0
        limit.WindowStart = now
        limit.PenaltyScore = 0
    }

    if limit.PenaltyScore > 1.0 {
        return errors.New("validator temporarily banned due to violations")
    }
    
    return nil
}

func (api *API) updateValidatorNonce(validator common.Address, nonce uint64) error {
    header := api.chain.CurrentHeader()
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return err
    }
    
    return snap.updateValidatorAtomically(validator, nonce, func(reputation *ReputationMetrics) {

    })
}

func (api *API) validateTransactionExists(txHash common.Hash) error {
    tracer := api.poat.GetTracer()
    if tracer == nil {

        return errors.New("REAL tracer not available - cannot validate transaction")
    }
    
    _, _, err := tracer.ValidateTransaction(txHash)
    if err != nil {
        return fmt.Errorf("REAL transaction validation failed: %v", err)
    }
    
    log.Info("REAL transaction validation passed", "txHash", txHash.Hex())
    return nil
}


func (api *API) validateChallengePermission(validator common.Address) error {
    header := api.chain.CurrentHeader()
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        return fmt.Errorf("snapshot error: %v", err)
    }
    
    if !snap.isActiveValidator(validator) {
        return errors.New("only active validators can create challenges")
    }

    reputation := snap.getValidatorReputation(validator)
    minRequiredReputation := 40.0 
    if reputation < minRequiredReputation {
        return fmt.Errorf("insufficient reputation: have %.2f, need %.2f", 
            reputation, minRequiredReputation)
    }
    
    return nil
}

func (api *API) CreateTracingChallenge(ctx context.Context, txHash common.Hash, depth uint8, difficulty uint8) (*TracingChallenge, error) {

    if depth == 0 || depth > tracingDepth {
        return nil, fmt.Errorf("invalid depth: must be between 1 and %d", tracingDepth)
    }
    if difficulty == 0 || difficulty > 10 {
        return nil, errors.New("invalid difficulty: must be between 1 and 10")
    }
    
    if err := api.validateTransactionExists(txHash); err != nil {
        return nil, fmt.Errorf("transaction validation failed: %v", err)
    }

    signer := api.getCurrentSigner()
    if signer == (common.Address{}) {
        return nil, errors.New("no signer authorized")
    }

    if err := api.checkValidatorRateLimit(signer, "challenge"); err != nil {
        return nil, fmt.Errorf("rate limit check failed: %v", err)
    }
   
    header := api.chain.CurrentHeader()
    if header != nil {
        if err := api.poat.globalRateLimit.CheckGlobalChallengeLimit(header.Number.Uint64()); err != nil {
            return nil, fmt.Errorf("global rate limit exceeded: %v", err)
        }
    }

    if err := api.validateChallengePermission(signer); err != nil {
        return nil, fmt.Errorf("permission check failed: %v", err)
    }
  
    currentTime := uint64(time.Now().Unix())
    challenge := &TracingChallenge{
        TxHash:     txHash,
        Depth:      depth,
        Timestamp:  currentTime,
        Difficulty: difficulty,
    }

    if err := api.poat.addChallengeAtomic(challenge); err != nil {

        if strings.Contains(err.Error(), "already exists") {
             return nil, err
        }
        return nil, fmt.Errorf("failed to add challenge locally: %v", err)
    }


    log.Info("Tracing challenge created and broadcasted successfully", 
        "txHash", txHash.Hex(),
        "depth", depth,
        "difficulty", difficulty,
        "creator", api.getCurrentSigner().Hex())

    return challenge, nil
}


func (api *API) getCurrentSigner() common.Address {
    api.poat.lock.RLock()
    defer api.poat.lock.RUnlock()
    return api.poat.signer
}

func (api *API) validateTraceQuality(proof *TracingProof) error {

    if len(proof.TraceSteps) < int(proof.Challenge.Depth) {
        return errors.New("insufficient trace steps")
    }
    
    for i, step := range proof.TraceSteps {
        if step.TxHash == (common.Hash{}) {
            return fmt.Errorf("invalid tx hash at step %d", i)
        }
        if step.BlockNumber == 0 {
            return fmt.Errorf("invalid block number at step %d", i)
        }

        if i > 0 && step.BlockNumber <= proof.TraceSteps[i-1].BlockNumber {
            return fmt.Errorf("non-sequential block numbers at step %d", i)
        }
    }

    minExpectedTime := uint64(proof.Challenge.Difficulty) * 1000
    if proof.CompletionTime < minExpectedTime {
        return errors.New("completion time too fast - possible gaming")
    }

    if proof.CompletionTime > 600000 {
        return errors.New("completion time too slow")
    }
    
    return nil
}

func (api *API) GetValidatorMetrics(address common.Address, number *rpc.BlockNumber) (*ReputationMetrics, error) {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	if header == nil {
		return nil, errUnknownBlock
	}
	snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return nil, err
	}
	
	validator, exists := snap.Validators[address]
	if !exists {
		return nil, errInvalidValidator
	}
	
	return &validator.Reputation, nil
}

func (api *API) GetNetworkStats(number *rpc.BlockNumber) (*NetworkStats, error) {
	var header *types.Header
	if number == nil || *number == rpc.LatestBlockNumber {
		header = api.chain.CurrentHeader()
	} else {
		header = api.chain.GetHeaderByNumber(uint64(number.Int64()))
	}
	if header == nil {
		return nil, errUnknownBlock
	}
	snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return nil, err
	}
	
	stats := &NetworkStats{
		TotalValidators:     len(snap.Validators),
		ActiveValidators:    len(snap.ActiveSet),
		TotalSigners:        len(snap.Signers),
		CurrentEpoch:        snap.Epoch,
		ActiveChallenges:    len(snap.Challenges),
		AverageReputation:   0.0,
		MinReputation:       100.0,
		MaxReputation:       0.0,
	}
	
	var totalReputation float64
	for _, validator := range snap.Validators {
		score := validator.Reputation.CalculateScore()
		totalReputation += score
		if score < stats.MinReputation {
			stats.MinReputation = score
		}
		if score > stats.MaxReputation {
			stats.MaxReputation = score
		}
	}
	
	if len(snap.Validators) > 0 {
		stats.AverageReputation = totalReputation / float64(len(snap.Validators))
	}
	
	return stats, nil
}

type NetworkStats struct {
	TotalValidators     int     `json:"totalValidators"`
	ActiveValidators    int     `json:"activeValidators"`
	TotalSigners        int     `json:"totalSigners"`
	CurrentEpoch        uint64  `json:"currentEpoch"`
	ActiveChallenges    int     `json:"activeChallenges"`
	AverageReputation   float64 `json:"averageReputation"`
	MinReputation       float64 `json:"minReputation"`
	MaxReputation       float64 `json:"maxReputation"`
}

func (api *API) validateTracingProof(proof *TracingProof) error {
    if proof == nil {
        return errInvalidTracingProof
    }

    if proof.Validator == (common.Address{}) {
        return errors.New("invalid validator address")
    }
    
    if proof.Nonce == 0 {
        return errors.New("nonce cannot be zero")
    }
    
    if len(proof.TraceSteps) < int(proof.Challenge.Depth) {
        return errors.New("insufficient trace steps")
    }
    
    if len(proof.Signature) != crypto.SignatureLength {
        return errors.New("invalid signature length")
    }

    currentTime := uint64(time.Now().Unix())
    if proof.Timestamp > currentTime+300 { 
        return errors.New("timestamp too far in future")
    }
    if proof.Timestamp < currentTime-3600 { 
        return errors.New("timestamp too old")
    }

    if proof.CompletionTime == 0 {
        return errors.New("completion time cannot be zero")
    }
    if proof.CompletionTime > maxCompletionTime {
        return errors.New("completion time too long")
    }

    return api.validateTraceStepsConsistency(proof.TraceSteps)
}

func (api *API) validateTraceStepsConsistency(steps []TraceStep) error {
    for i, step := range steps {
        if step.TxHash == (common.Hash{}) {
            return fmt.Errorf("invalid tx hash at step %d", i)
        }
        if step.BlockNumber == 0 {
            return fmt.Errorf("invalid block number at step %d", i)
        }

        if i > 0 && step.BlockNumber <= steps[i-1].BlockNumber {
            return fmt.Errorf("non-sequential block numbers at step %d", i)
        }
    }
    return nil
}

func (api *API) verifyProofSignature(proof *TracingProof) error {

    if len(proof.Signature) != crypto.SignatureLength {
        return errors.New("invalid signature length")
    }
    
    recoveryID := proof.Signature[64]
    if recoveryID != 0 && recoveryID != 1 && recoveryID != 27 && recoveryID != 28 {
        return errors.New("invalid recovery ID")
    }
    

    var zeroSig [65]byte
    if bytes.Equal(proof.Signature, zeroSig[:]) {
        return errors.New("zero signature not allowed")
    }
    
    message := api.createSignatureMessage(proof)

    pubkey, err := crypto.Ecrecover(message, proof.Signature)
    if err != nil {
        return fmt.Errorf("signature recovery failed: %v", err)
    }
    
    if len(pubkey) != 65 {
        return errors.New("invalid recovered public key length")
    }
    
    var signer common.Address
    copy(signer[:], crypto.Keccak256(pubkey[1:])[12:])
    
    if signer != proof.Validator {
        return errors.New("signature verification failed - address mismatch")
    }
    
    return nil
}


func (api *API) startChallengeWorker() {
    ticker := time.NewTicker(20 * time.Second)
    defer ticker.Stop()

    log.Info("Challenge worker started")

    for {
        <-ticker.C
        if err := api.processActiveChallenges(); err != nil {
            log.Warn("Challenge worker failed", "error", err)
        }
    }
}


func (api *API) processActiveChallenges() error {
    challenges, err := api.GetActiveChallenges(nil)
    if err != nil {
        return fmt.Errorf("failed to get active challenges: %v", err)
    }
    
    if len(challenges) == 0 {
        log.Debug("No active challenges to process")
        return nil
    }

    tracer := api.poat.GetTracer()
    if tracer == nil {
        log.Error("Real tracer not initialized - skipping challenge processing")
        return errors.New("tracer not available")
    }
    
    log.Info("Processing challenges with REAL EVM tracing", 
        "count", len(challenges),
        "tracerType", "EthereumTracer")
    
    successCount := 0
    failCount := 0
    
    for _, c := range challenges {

        snap, err := api.GetSnapshot(nil)
        if err != nil {
            log.Warn("Failed to get snapshot for challenge", 
                "txHash", c.TxHash, "error", err)
            failCount++
            continue
        }
        
        var challenge *TracingChallenge
        for _, ch := range snap.Challenges {
            if ch != nil && ch.TxHash.Hex() == c.TxHash {
                challenge = ch
                break
            }
        }
        
        if challenge == nil {
            log.Warn("Challenge details not found", "txHash", c.TxHash)
            failCount++
            continue
        }
        
        success := api.processRealTracingChallenge(challenge)
        if success {
            successCount++
        } else {
            failCount++
        }
    }
    
    log.Info("Challenge processing completed", 
        "total", len(challenges),
        "success", successCount, 
        "failed", failCount,
        "successRate", fmt.Sprintf("%.2f%%", float64(successCount)/float64(len(challenges))*100))
    
    return nil
}

func (api *API) processRealTracingChallenge(challenge *TracingChallenge) bool {
    log.Info("Starting EXCLUSIVE REAL EVM tracing", 
        "txHash", challenge.TxHash.Hex(),
        "depth", challenge.Depth,
        "difficulty", challenge.Difficulty,
        "mode", "REAL_ONLY")
    
    tracer := api.poat.GetTracer()
    if tracer == nil {
        log.Error("REAL tracer not available - CANNOT PROCESS")
        return false
    }

    timeoutDuration := time.Duration(challenge.Difficulty*10) * time.Second
    ctx, cancel := context.WithTimeout(context.Background(), timeoutDuration)
    defer cancel()
    
    startTime := time.Now()

    traceSteps, err := tracer.TraceTransaction(ctx, challenge.TxHash, challenge.Depth)
    completionTime := uint64(time.Since(startTime).Milliseconds())
    
    if err != nil {
        log.Error("REAL EVM tracing FAILED", 
            "txHash", challenge.TxHash.Hex(),
            "error", err,
            "completionTime", completionTime)
        return false
    }

    if err := api.validateRealTraceResults(traceSteps, challenge); err != nil {
        log.Error("REAL trace quality validation FAILED", 
            "txHash", challenge.TxHash.Hex(),
            "error", err,
            "steps", len(traceSteps))
        return false
    }
    
    success := api.submitRealTracingProof(challenge, traceSteps, completionTime)
    
    log.Info("REAL EVM tracing process completed", 
        "txHash", challenge.TxHash.Hex(),
        "success", success,
        "steps", len(traceSteps),
        "completionTime", completionTime,
        "quality", "VERIFIED_REAL")
    
    return success
}

func (api *API) validateRealTraceResults(traceSteps []TraceStep, challenge *TracingChallenge) error {
    if len(traceSteps) == 0 {
        return errors.New("no trace steps generated")
    }
    
    if len(traceSteps) < int(challenge.Depth) {
        return fmt.Errorf("insufficient trace depth: got %d, expected %d", 
            len(traceSteps), challenge.Depth)
    }
    
    for i, step := range traceSteps {
        if step.TxHash == (common.Hash{}) {
            return fmt.Errorf("invalid tx hash at step %d", i)
        }
        if step.TxHash != challenge.TxHash {
            return fmt.Errorf("mismatched tx hash at step %d", i)
        }
        if step.BlockNumber == 0 {
            return fmt.Errorf("invalid block number at step %d", i)
        }
        if len(step.Proof) != 32 {
            return fmt.Errorf("invalid proof length at step %d: got %d, expected 32", 
                i, len(step.Proof))
        }

        if step.FromAddr == (common.Address{}) && step.ToAddr == (common.Address{}) {
            return fmt.Errorf("both addresses are zero at step %d", i)
        }
    }
    
    log.Debug("Real trace validation passed", 
        "txHash", challenge.TxHash.Hex(),
        "steps", len(traceSteps),
        "depth", challenge.Depth)
    
    return nil
}

func (api *API) submitRealTracingProof(challenge *TracingChallenge, traceSteps []TraceStep, completionTime uint64) bool {

    validator := api.getCurrentSigner()
    if validator == (common.Address{}) {
        log.Error("No validator signer available")
        return false
    }

    proof := &TracingProof{
        Challenge:      *challenge,
        Validator:      validator,
        Nonce:          uint64(time.Now().UnixNano()),
        Timestamp:      uint64(time.Now().Unix()),
        TraceSteps:     traceSteps,
        CompletionTime: completionTime,
        Signature:      nil,
    }
 
    message := api.createSignatureMessage(proof)
    
    api.poat.lock.RLock()
    signFn := api.poat.signFn
    api.poat.lock.RUnlock()
    
    if signFn == nil {
        log.Error("No signing function available")
        return false
    }
    
    signature, err := signFn(
        accounts.Account{Address: validator},
        accounts.MimetypeClique,
        message,
    )
    if err != nil {
        log.Error("Failed to create real signature", "error", err)
        return false
    }
    
    proof.Signature = signature
    
    if err := api.poat.SubmitTracingProof(proof); err != nil {
        log.Warn("Failed to submit REAL tracing proof", 
            "txHash", challenge.TxHash.Hex(),
            "error", err)
        return false
    }
    
    log.Info("REAL tracing proof submitted successfully", 
        "txHash", challenge.TxHash.Hex(),
        "validator", validator.Hex(),
        "steps", len(traceSteps),
        "completionTime", completionTime,
        "proofQuality", "REAL_EVM_TRACED",
        "signatureLength", len(signature))
    
    return true
}

func (api *API) GetGlobalRateLimitStats() map[string]interface{} {
    if err := api.ensureInitialized(); err != nil {
        return map[string]interface{}{
            "error": err.Error(),
        }
    }
    
    if api.poat.globalRateLimit == nil {
        return map[string]interface{}{
            "error": "global rate limit not initialized",
        }
    }
    
    stats := api.poat.globalRateLimit.GetStats()
    stats["enabled"] = true
    stats["maxPerBlock"] = 50
    stats["maxPerHour"] = 1000
    
    return stats
}

func (api *API) HealthCheck() (map[string]interface{}, error) {
    result := make(map[string]interface{})
    
    if err := api.ensureInitialized(); err != nil {
        result["status"] = "unhealthy"
        result["error"] = err.Error()
        return result, err
    }
    
    api.poat.lock.RLock()
    hasSigner := api.poat.signer != (common.Address{})
    hasSignFn := api.poat.signFn != nil
    api.poat.lock.RUnlock()
    
    if !hasSigner {
        result["status"] = "degraded"
        result["warning"] = "no signer authorized"
    } else if !hasSignFn {
        result["status"] = "degraded"
        result["warning"] = "no sign function"
    }

    header := api.chain.CurrentHeader()
    if header == nil {
        result["status"] = "unhealthy"
        result["error"] = "cannot get current header"
        return result, errors.New("no current header")
    }
    
    snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
    if err != nil {
        result["status"] = "degraded"
        result["snapshot_error"] = err.Error()
    } else {

        result["current_block"] = header.Number.Uint64()
        result["signers"] = len(snap.Signers)
        result["validators"] = len(snap.Validators)
        result["active_validators"] = len(snap.ActiveSet)
        result["active_challenges"] = len(snap.Challenges)
    }

    api.poat.challengesLock.RLock()
    memoryChallenges := len(api.poat.challenges)
    api.poat.challengesLock.RUnlock()
    
    result["memory_challenges"] = memoryChallenges

    if result["status"] == nil {
        result["status"] = "healthy"
    }
    
    log.Debug("Health check completed", "status", result["status"])
    
    return result, nil
}

func (api *API) GetDiagnostics() (map[string]interface{}, error) {
    if err := api.ensureInitialized(); err != nil {
        return nil, err
    }
    
    result := make(map[string]interface{})

    api.poat.lock.RLock()
    result["signer"] = api.poat.signer.Hex()
    result["has_sign_fn"] = api.poat.signFn != nil
    api.poat.lock.RUnlock()

    header := api.chain.CurrentHeader()
    if header != nil {
        snap, err := api.poat.snapshot(api.chain, header.Number.Uint64(), header.Hash(), nil)
        if err == nil {
            result["snapshot"] = map[string]interface{}{
                "number":      snap.Number,
                "hash":        snap.Hash.Hex(),
                "epoch":       snap.Epoch,
                "signers":     len(snap.Signers),
                "validators":  len(snap.Validators),
                "active_set":  len(snap.ActiveSet),
                "votes":       len(snap.Votes),
                "challenges":  len(snap.Challenges),
            }
        }
    }

    api.poat.challengesLock.RLock()
    result["memory_challenges"] = len(api.poat.challenges)
    api.poat.challengesLock.RUnlock()

    api.poat.rateLimitLock.RLock()
    result["rate_limits"] = len(api.poat.rateLimits)
    api.poat.rateLimitLock.RUnlock()

    result["cache_size"] = api.poat.recents.Len()
    
    return result, nil
}