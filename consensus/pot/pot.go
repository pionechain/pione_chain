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
	"errors"
	"fmt"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	lru "github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/misc"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
	"io"
	"math/big"
	"math/rand"
	"os"
	"sync"
	"time"
)

const (
	// checkpointInterval is the number of blocks after which voting snapshots
	// are saved to disk for faster recovery during node restarts.
	checkpointInterval = 1024

	// inmemorySnapshots is the number of recent snapshots kept in memory
	// for quick access without database lookups.
	inmemorySnapshots = 128

	// inmemorySignatures is the number of recent block signatures cached
	// in memory to avoid repeated ecrecover operations.
	inmemorySignatures = 4096

	// inmemoryTraces is the number of recent tracing challenge records
	// kept in memory for performance optimization.
	inmemoryTraces = 4096

	// tracingDepth is the maximum depth for transaction tracing challenges.
	// Validators must be able to trace transaction call chains up to this depth.
	tracingDepth = 10

	// wiggleTime is the random delay added to out-of-turn block production
	// to ensure fairness and prevent consistent block proposer advantage.
	wiggleTime = 500 * time.Millisecond

	// extraVanity is the fixed number of prefix bytes in the block header's
	// Extra field reserved for arbitrary validator vanity data.
	extraVanity = 32

	// extraSeal is the fixed number of suffix bytes in the block header's
	// Extra field reserved for the validator's signature.
	extraSeal = crypto.SignatureLength

	// maxCompletionTime is the maximum time in milliseconds allowed
	// for a validator to complete a tracing challenge (60 seconds).
	maxCompletionTime = 60000

	// activeSetUpdateInterval is the number of blocks between updates
	// to the active validator set based on reputation scores.
	activeSetUpdateInterval = 100
)

// Protocol constants for PoAT consensus.
var (
	// epochLength is the default number of blocks after which all pending votes
	// are reset and a checkpoint with the current validator set is created.
	epochLength = uint64(30000)

	// nonceAuthVote is the magic nonce value (0xffffffffffffffff) used in block
	// headers to signal a vote to authorize a new validator.
	nonceAuthVote = hexutil.MustDecode("0xffffffffffffffff")

	// nonceDropVote is the magic nonce value (0x0000000000000000) used in block
	// headers to signal a vote to deauthorize an existing validator.
	nonceDropVote = hexutil.MustDecode("0x0000000000000000")

	// uncleHash is always Keccak256(RLP([])) since uncle blocks have no meaning
	// in proof-of-authority consensus protocols.
	uncleHash = types.CalcUncleHash(nil)

	// diffInTurn is the block difficulty (2) assigned when a validator produces
	// a block during their designated turn in the round-robin schedule.
	diffInTurn = big.NewInt(2)

	// diffNoTurn is the block difficulty (1) assigned when a validator produces
	// a block outside their designated turn (allowed but discouraged).
	diffNoTurn = big.NewInt(1)
)

// Consensus error definitions returned during block and header validation.
var (
	// errUnknownBlock is returned when processing a block that doesn't exist
	// in the local chain or cannot be resolved.
	errUnknownBlock = errors.New("unknown block")

	// errInvalidValidator is returned when a validator address is malformed
	// or doesn't meet the required criteria.
	errInvalidValidator = errors.New("invalid validator")

	// errInvalidTracingProof is returned when a submitted tracing proof
	// fails verification or doesn't match the challenge requirements.
	errInvalidTracingProof = errors.New("invalid tracing proof")

	// errValidatorNotActive is returned when a validator attempts an action
	// but is not in the active validator set.
	errValidatorNotActive = errors.New("validator not active")

	// errMissingVanity is returned when the block header's Extra field
	// doesn't contain the required 32-byte vanity prefix.
	errMissingVanity = errors.New("extra-data 32 byte vanity prefix missing")

	// errMissingSignature is returned when the block header's Extra field
	// doesn't contain the required 65-byte signature suffix.
	errMissingSignature = errors.New("extra-data 65 byte signature suffix missing")

	// errInvalidTimestamp is returned when a block's timestamp is invalid
	// (e.g., too close to parent or in the future beyond tolerance).
	errInvalidTimestamp = errors.New("invalid timestamp")

	// errUnauthorizedSigner is returned when a block is signed by an address
	// that is not in the current set of authorized validators.
	errUnauthorizedSigner = errors.New("unauthorized signer")

	// errRecentlySigned is returned when a validator attempts to sign a block
	// but has signed too recently according to the rotation rules.
	errRecentlySigned = errors.New("recently signed")

	// errInvalidVote is returned when a validator vote (authorize/deauthorize)
	// has an invalid format or targets an invalid address.
	errInvalidVote = errors.New("invalid vote")

	// errInvalidVotingChain is returned when the voting chain has been
	// corrupted or contains invalid state transitions.
	errInvalidVotingChain = errors.New("invalid voting chain")
)

// SignerFn is a callback function signature for signing block headers.
// It takes an account, MIME type, and message to sign, returning the signature bytes.
// This abstraction allows different signing implementations (e.g., local keys, hardware wallets).
type SignerFn func(account accounts.Account, mimeType string, message []byte) ([]byte, error)

// ReputationMetrics tracks performance and reliability metrics for validators.
// These metrics are used to calculate an overall reputation score that influences
// validator selection and authorization decisions.
type ReputationMetrics struct {
	// TotalBlocks is the total number of blocks proposed by this validator.
	TotalBlocks uint64 `json:"totalBlocks"`

	// ValidBlocks is the number of valid blocks that were accepted by the network.
	ValidBlocks uint64 `json:"validBlocks"`

	// SuccessfulTraces is the number of tracing challenges successfully completed.
	SuccessfulTraces uint64 `json:"successfulTraces"`

	// TotalTraces is the total number of tracing challenges assigned to this validator.
	TotalTraces uint64 `json:"totalTraces"`

	// UptimeScore represents the validator's availability as a percentage (0.0-1.0).
	UptimeScore float64 `json:"uptimeScore"`

	// LatencyScore represents the validator's average response time quality (0.0-1.0).
	// Higher scores indicate faster response times.
	LatencyScore float64 `json:"latencyScore"`

	// LastActive is the block number at which this validator was last active.
	LastActive uint64 `json:"lastActive"`
}

// CalculateScore computes the overall reputation score (0-100) for this validator.
// The score is a weighted combination of multiple performance metrics:
//   - Block validation rate: 30% weight
//   - Tracing success rate: 40% weight
//   - Uptime score: 20% weight
//   - Latency score: 10% weight
//
// Returns 0.0 if the validator has no recorded activity.
func (rm *ReputationMetrics) CalculateScore() float64 {
	// No activity = no score
	if rm.TotalBlocks == 0 && rm.TotalTraces == 0 {
		return 0.0
	}

	// Block validation success rate (30% weight)
	blockScore := 0.0
	if rm.TotalBlocks > 0 {
		blockScore = float64(rm.ValidBlocks) / float64(rm.TotalBlocks) * 30.0
	}

	// Tracing challenge success rate (40% weight - most important)
	traceScore := 0.0
	if rm.TotalTraces > 0 {
		traceScore = float64(rm.SuccessfulTraces) / float64(rm.TotalTraces) * 40.0
	}

	// Uptime availability (20% weight)
	uptimeScore := rm.UptimeScore * 20.0

	// Response latency quality (10% weight)
	latencyScore := rm.LatencyScore * 10.0

	return blockScore + traceScore + uptimeScore + latencyScore
}

// TracingChallenge represents a computational challenge issued to validators.
// Validators must trace the execution path of the specified transaction
// to prove their computational capabilities and maintain their reputation.
type TracingChallenge struct {
	// TxHash is the transaction hash that must be traced.
	TxHash common.Hash `json:"txHash"`

	// Depth is the required tracing depth (call chain levels to trace).
	Depth uint8 `json:"depth"`

	// Timestamp is the Unix timestamp when this challenge was created.
	Timestamp uint64 `json:"timestamp"`

	// Difficulty is the challenge difficulty level (1-10), affecting scoring.
	Difficulty uint8 `json:"difficulty"`
}

// TracingProof is a validator's response to a tracing challenge.
// It contains the traced execution path and cryptographic proof of authenticity.
type TracingProof struct {
	// Challenge is the original challenge being responded to.
	Challenge TracingChallenge `json:"challenge"`

	// Validator is the address of the validator submitting this proof.
	Validator common.Address `json:"validator"`

	// Nonce is a unique number to prevent replay attacks.
	Nonce uint64 `json:"nonce"`

	// Timestamp is the Unix timestamp when this proof was created.
	Timestamp uint64 `json:"timestamp"`

	// TraceSteps contains the traced execution path of the transaction.
	TraceSteps []TraceStep `json:"traceSteps"`

	// CompletionTime is the time taken to complete the trace (milliseconds).
	CompletionTime uint64 `json:"completionTime"`

	// Signature is the validator's cryptographic signature over the proof data.
	Signature []byte `json:"signature"`
}

// TraceStep represents a single step in the transaction execution trace.
// Each step captures one transaction or internal call in the execution path.
type TraceStep struct {
	// TxHash is the transaction hash for this step.
	TxHash common.Hash `json:"txHash"`

	// BlockNumber is the block containing this transaction.
	BlockNumber uint64 `json:"blockNumber"`

	// FromAddr is the sender address for this call.
	FromAddr common.Address `json:"fromAddr"`

	// ToAddr is the recipient address for this call.
	ToAddr common.Address `json:"toAddr"`

	// Value is the amount of native currency transferred in this call.
	Value *big.Int `json:"value"`

	// Proof is cryptographic proof data (e.g., Merkle proof) for verification.
	Proof []byte `json:"proof"`
}

// ecrecover extracts the Ethereum account address from a signed header.
// It uses an LRU cache to avoid repeated expensive ecrecover operations.
//
// Parameters:
//   - header: The block header containing the signature in its Extra field
//   - sigcache: LRU cache mapping header hashes to recovered signer addresses
//
// Returns the signer's Ethereum address or an error if recovery fails.
func ecrecover(header *types.Header, sigcache *sigLRU) (common.Address, error) {
	// Check cache first to avoid expensive computation
	hash := header.Hash()
	if address, known := sigcache.Get(hash); known {
		return address, nil
	}

	// Extract signature from header's extra-data suffix
	if len(header.Extra) < extraSeal {
		return common.Address{}, errMissingSignature
	}
	signature := header.Extra[len(header.Extra)-extraSeal:]

	// Recover public key from signature and derive Ethereum address
	pubkey, err := crypto.Ecrecover(SealHash(header).Bytes(), signature)
	if err != nil {
		return common.Address{}, err
	}
	var signer common.Address
	copy(signer[:], crypto.Keccak256(pubkey[1:])[12:])

	// Cache the result for future lookups
	sigcache.Add(hash, signer)
	return signer, nil
}

// ValidatorRateLimit tracks rate limiting state for a validator to prevent spam
// and ensure fair resource usage across the network.
type ValidatorRateLimit struct {
	// LastChallenge is the timestamp of the last challenge issued to this validator.
	LastChallenge time.Time

	// ChallengeCount is the total number of challenges issued in the current window.
	ChallengeCount uint64

	// ProofCount is the total number of proofs submitted in the current window.
	ProofCount uint64

	// WindowStart is the timestamp when the current rate limiting window began.
	WindowStart time.Time

	// PenaltyScore tracks accumulated penalties for rate limit violations (0.0-1.0).
	PenaltyScore float64
}

// PoAT is the Proof-of-Tracing consensus engine implementation.
// It manages validator authorization, block production scheduling, tracing challenges,
// and reputation tracking in a thread-safe manner.
type PoAT struct {
	// config contains the PoAT-specific consensus configuration parameters.
	config *params.PoTConfig

	// db is the persistent database for storing snapshots and state.
	db ethdb.Database

	// recents is an LRU cache of recent snapshots for fast access.
	recents *lru.Cache[common.Hash, *Snapshot]

	// signatures is an LRU cache of recent block signatures to avoid ecrecover.
	signatures *sigLRU

	// rateLimit manages persistent rate limiting across node restarts.
	rateLimit *PersistentRateLimit

	// proposals tracks pending validator authorization votes.
	proposals map[common.Address]bool

	// signer is the Ethereum address of this node's validator (if authorized).
	signer common.Address

	// signFn is the callback function used to sign blocks.
	signFn SignerFn

	// lock protects concurrent access to signer, signFn, and proposals.
	lock sync.RWMutex

	// challengesLock protects concurrent access to the challenges map.
	challengesLock sync.RWMutex

	// rateLimitLock protects concurrent access to the rateLimits map.
	rateLimitLock sync.RWMutex

	// seenProofs is an LRU cache to detect duplicate proof submissions.
	seenProofs *lru.Cache[common.Hash, bool]

	// challenges stores active tracing challenges indexed by transaction hash.
	challenges map[common.Hash]*TracingChallenge

	// rateLimits stores rate limiting state for each validator.
	rateLimits map[common.Address]*ValidatorRateLimit

	// fakeDiff disables difficulty verification (for testing only).
	fakeDiff bool

	// snapshotManager handles advanced snapshot operations and persistence.
	snapshotManager *SnapshotManager

	// tracer provides transaction tracing capabilities for challenge generation.
	tracer RealTracer

	// chain provides read access to the blockchain headers for sync detection.
	chain consensus.ChainHeaderReader

	// globalRateLimit enforces network-wide rate limits to prevent DoS attacks.
	globalRateLimit *GlobalRateLimit
}

// New creates a new Proof-of-Tracing consensus engine instance.
//
// This function initializes all necessary data structures including:
//   - LRU caches for snapshots, signatures, and proofs
//   - Rate limiting mechanisms (both per-validator and global)
//   - Snapshot manager for state persistence
//   - Challenge and proposal tracking maps
//
// Parameters:
//   - config: PoAT-specific configuration including epoch length and validator limits
//   - db: Persistent database for storing snapshots and historical data
//
// Returns a fully initialized PoAT engine, or nil if initialization fails.
func New(config *params.PoTConfig, db ethdb.Database) *PoAT {
	// Validate required parameters
	if config == nil {
		log.Error("PoAT config is nil")
		return nil
	}
	if db == nil {
		log.Error("Database is nil")
		return nil
	}

	// Apply default configuration values
	conf := *config
	if conf.Epoch == 0 {
		conf.Epoch = epochLength
		log.Info("Using default epoch length", "epoch", epochLength)
	}

	// Initialize LRU cache for recent snapshots
	recents := lru.NewCache[common.Hash, *Snapshot](inmemorySnapshots)
	if recents == nil {
		log.Error("Failed to create recents cache")
		return nil
	}

	// Initialize LRU cache for signature verification results
	signatures := lru.NewCache[common.Hash, common.Address](inmemorySignatures)
	if signatures == nil {
		log.Error("Failed to create signatures cache")
		return nil
	}

	// Initialize LRU cache for duplicate proof detection
	seenProofs := lru.NewCache[common.Hash, bool](inmemoryTraces)
	if seenProofs == nil {
		log.Error("Failed to create seen proofs cache")
		return nil
	}

	// Initialize persistent rate limiting (survives node restarts)
	rateLimit := NewPersistentRateLimit(db)
	if rateLimit == nil {
		log.Error("Failed to create persistent rate limit")
		return nil
	}

	// Create the main PoAT engine instance
	poat := &PoAT{
		config:          &conf,
		db:              db,
		recents:         recents,
		signatures:      signatures,
		seenProofs:      seenProofs,
		rateLimit:       rateLimit,
		proposals:       make(map[common.Address]bool),
		challenges:      make(map[common.Hash]*TracingChallenge),
		rateLimits:      make(map[common.Address]*ValidatorRateLimit),
		globalRateLimit: NewGlobalRateLimit(),
	}

	// Initialize snapshot manager for advanced snapshot operations
	poat.snapshotManager = NewSnapshotManager(poat)
	if poat.snapshotManager == nil {
		log.Error("Failed to create snapshot manager")
		return nil
	}

	log.Info("PoAT consensus engine created successfully",
		"epoch", conf.Epoch,
		"maxCandidates", conf.MaxCandidates)

	return poat
}

// addChallengeAtomic adds a new tracing challenge to the in-memory pool atomically.
//
// This method is thread-safe and ensures:
//   - No duplicate challenges for the same transaction
//   - Memory pool doesn't exceed the maximum size
//   - Proper locking to prevent race conditions
//
// Parameters:
//   - challenge: The tracing challenge to add
//
// Returns an error if the challenge already exists or the pool is full.
func (poat *PoAT) addChallengeAtomic(challenge *TracingChallenge) error {
	poat.challengesLock.Lock()
	defer poat.challengesLock.Unlock()

	// Use the transaction hash as the unique identifier
	hash := common.BytesToHash(challenge.TxHash[:])

	// Prevent duplicate challenges for the same transaction
	if _, exists := poat.challenges[hash]; exists {
		return errors.New("challenge already exists")
	}

	// Enforce memory pool size limit to prevent unbounded growth
	const maxMemoryChallenges = 1000
	if len(poat.challenges) >= maxMemoryChallenges {
		return errors.New("in-memory challenge pool is full")
	}

	// Add the challenge to the pool
	poat.challenges[hash] = challenge

	log.Debug("Challenge added to in-memory pool", "txHash", challenge.TxHash.Hex())
	return nil
}

// InitializeGenesis creates and stores the genesis snapshot with initial validators.
//
// This method must be called during blockchain initialization to establish
// the initial set of authorized validators. It creates a genesis snapshot
// at block 0 and persists it to both the database and in-memory cache.
//
// Parameters:
//   - chain: Chain reader for accessing the genesis block
//   - genesisSigners: Initial set of authorized validator addresses
//
// Returns an error if initialization fails at any step.
func (poat *PoAT) InitializeGenesis(chain consensus.ChainHeaderReader, genesisSigners []common.Address) error {
	// Validate inputs
	if chain == nil {
		return errors.New("chain is nil")
	}
	if len(genesisSigners) == 0 {
		return errors.New("genesis signers cannot be empty")
	}

	// Retrieve the genesis block header
	genesis := chain.GetHeaderByNumber(0)
	if genesis == nil {
		return errors.New("genesis block not found")
	}

	// Create the initial snapshot with genesis validators
	snap := newSnapshot(poat.config, poat.signatures, 0, genesis.Hash(), genesisSigners)
	if snap == nil {
		return errors.New("failed to create genesis snapshot")
	}

	// Persist the genesis snapshot to database for recovery
	if err := snap.store(poat.db); err != nil {
		return fmt.Errorf("failed to store genesis snapshot: %v", err)
	}

	// Cache the snapshot for immediate access
	poat.recents.Add(genesis.Hash(), snap)

	log.Info("Genesis PoAT snapshot initialized",
		"signers", len(genesisSigners),
		"validators", len(snap.Validators),
		"hash", genesis.Hash().Hex())

	return nil
}

// ValidateConfig checks that the PoAT configuration is valid and applies defaults.
//
// This method validates critical configuration parameters and sets sensible
// defaults for optional parameters if not specified. It should be called
// during engine initialization or when updating configuration.
//
// Validation rules:
//   - Config must not be nil
//   - Epoch must be greater than 0
//   - Period must be at least 1 second
//   - MaxCandidates defaults to 21 if not set
//
// Returns an error if validation fails.
func (poat *PoAT) ValidateConfig() error {
	if poat.config == nil {
		return errors.New("config is nil")
	}

	if poat.config.Epoch == 0 {
		return errors.New("epoch cannot be zero")
	}

	if poat.config.Period < 1 {
		return errors.New("period must be at least 1 second")
	}

	if poat.config.MaxCandidates == 0 {
		poat.config.MaxCandidates = 21 // Default value
		log.Info("Using default max candidates", "value", 21)
	}

	return nil
}

// Author retrieves the Ethereum address of the validator who signed the block.
//
// This implements the consensus.Engine interface. It extracts the signer's
// address from the block header's signature using ECDSA public key recovery.
//
// Parameters:
//   - header: The block header containing the signature
//
// Returns the signer's address or an error if recovery fails.
func (poat *PoAT) Author(header *types.Header) (common.Address, error) {
	return ecrecover(header, poat.signatures)
}

// VerifyHeader checks whether a block header conforms to the consensus rules.
//
// This implements the consensus.Engine interface for single header verification.
// It validates the header's structure, timestamp, extra data, and other fields
// according to PoAT consensus protocol requirements.
//
// Parameters:
//   - chain: Chain reader for accessing parent blocks and configuration
//   - header: The block header to verify
//
// Returns nil if valid, or an error describing the validation failure.
func (poat *PoAT) VerifyHeader(chain consensus.ChainHeaderReader, header *types.Header) error {
	return poat.verifyHeader(chain, header, nil)
}

// VerifyHeaders is similar to VerifyHeader but verifies a batch of headers concurrently.
//
// This method spawns a goroutine to verify headers in sequence while allowing
// the caller to abort the process early via the returned abort channel.
//
// Parameters:
//   - chain: Chain reader for accessing parent blocks
//   - headers: Slice of headers to verify
//
// Returns:
//   - abort channel: Send to this to stop verification
//   - results channel: Receives verification results (nil or error) for each header
func (poat *PoAT) VerifyHeaders(chain consensus.ChainHeaderReader, headers []*types.Header) (chan<- struct{}, <-chan error) {
	abort := make(chan struct{})
	results := make(chan error, len(headers))

	go func() {
		for i, header := range headers {
			err := poat.verifyHeader(chain, header, headers[:i])

			select {
			case <-abort:
				return
			case results <- err:
			}
		}
	}()
	return abort, results
}

// SyncTracingChallenges synchronizes tracing challenges from the blockchain to memory.
//
// This method retrieves the latest snapshot from the chain and merges any
// challenges stored in the snapshot into the in-memory challenge pool.
// Expired challenges (older than 30 minutes) are automatically filtered out.
//
// The synchronization is thread-safe and ensures:
//   - No duplicate challenges are added
//   - Expired challenges are pruned
//   - Memory pool is initialized if needed
//
// Parameters:
//   - chain: Chain reader for accessing current state
//
// Returns an error if the sync operation fails.
func (poat *PoAT) SyncTracingChallenges(chain consensus.ChainHeaderReader) error {
	if chain == nil {
		return errors.New("chain is nil")
	}

	// Retrieve the current blockchain head
	header := chain.CurrentHeader()
	if header == nil {
		return errors.New("current header is nil")
	}

	// Get the latest snapshot containing challenge data
	snap, err := poat.snapshot(chain, header.Number.Uint64(), header.Hash(), nil)
	if err != nil {
		return fmt.Errorf("snapshot error: %v", err)
	}

	// Thread-safe challenge pool update
	poat.challengesLock.Lock()
	defer poat.challengesLock.Unlock()

	if poat.challenges == nil {
		poat.challenges = make(map[common.Hash]*TracingChallenge)
	}

	currentTime := uint64(time.Now().Unix())
	syncedCount := 0

	// Merge non-expired challenges from snapshot into memory
	for hash, challenge := range snap.Challenges {
		if challenge != nil {
			// Check if challenge has expired (30 minute default timeout)
			expired := false
			if expiry, exists := snap.ChallengeExpiry[hash]; exists {
				expired = currentTime > expiry
			} else {
				expired = currentTime > challenge.Timestamp+1800 // 30 minutes in seconds
			}

			// Only sync non-expired, non-duplicate challenges
			if !expired {
				if _, exists := poat.challenges[hash]; !exists {
					poat.challenges[hash] = challenge
					syncedCount++
				}
			}
		}
	}

	log.Info("Tracing challenges synchronized from network",
		"synced", syncedCount,
		"total_memory", len(poat.challenges),
		"total_snapshot", len(snap.Challenges))

	return nil
}

// StartNetworkSync starts a background goroutine that periodically syncs challenges.
//
// This method launches a continuous synchronization process that runs every 30 seconds,
// ensuring the local challenge pool stays up-to-date with the network state.
// The sync process runs indefinitely until the node is shut down.
//
// The synchronization:
//   - Runs in a separate goroutine (non-blocking)
//   - Executes every 30 seconds via a ticker
//   - Logs warnings on sync failures but continues running
//   - Automatically recovers from transient errors
//
// Parameters:
//   - chain: Chain reader for accessing blockchain state
func (poat *PoAT) StartNetworkSync(chain consensus.ChainHeaderReader) {
	if chain == nil {
		log.Error("Cannot start network sync with nil chain")
		return
	}

	// Create ticker for periodic synchronization (every 30 seconds)
	ticker := time.NewTicker(30 * time.Second)
	go func() {
		defer ticker.Stop()

		log.Info("PoAT network sync started")

		for {
			select {
			case <-ticker.C:
				// Attempt to sync challenges from network
				if err := poat.SyncTracingChallenges(chain); err != nil {
					log.Warn("Network sync failed", "error", err)
				} else {
					log.Debug("Network sync completed")
				}
			}
		}
	}()
}

// verifyHeader checks whether a header conforms to the PoAT consensus rules.
//
// This is the core validation method that checks all header fields independently
// of their relationship to the parent block. It validates:
//   - Basic structure (block number, timestamp)
//   - Checkpoint block rules (zero coinbase, proper nonce)
//   - Voting nonces (must be auth or drop vote values)
//   - Extra data format (vanity, signers list, signature)
//   - Protocol compliance (no mix digest, no uncles)
//   - Difficulty values (in-turn or out-of-turn)
//
// Parameters:
//   - chain: Chain reader for configuration access
//   - header: The header to verify
//   - parents: Optional list of parent headers (for batch verification)
//
// Returns nil if valid, or a specific error describing the validation failure.
func (poat *PoAT) verifyHeader(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header) error {
	// Block number must be present
	if header.Number == nil {
		return errUnknownBlock
	}
	number := header.Number.Uint64()

	// Block timestamp cannot be in the future
	if header.Time > uint64(time.Now().Unix()) {
		return consensus.ErrFutureBlock
	}

	// Checkpoint blocks must have zero beneficiary (coinbase)
	checkpoint := (number % poat.config.Epoch) == 0
	if checkpoint && header.Coinbase != (common.Address{}) {
		return errors.New("invalid checkpoint beneficiary")
	}

	// Nonce must be either auth vote (0xff...f) or drop vote (0x00...0)
	if !bytes.Equal(header.Nonce[:], nonceAuthVote) && !bytes.Equal(header.Nonce[:], nonceDropVote) {
		return errInvalidVote
	}
	// Checkpoint blocks must use drop vote nonce (no voting allowed)
	if checkpoint && !bytes.Equal(header.Nonce[:], nonceDropVote) {
		return errors.New("invalid checkpoint vote")
	}

	// Extra data must contain vanity prefix
	if len(header.Extra) < extraVanity {
		return errMissingVanity
	}
	// Extra data must contain signature suffix
	if len(header.Extra) < extraVanity+extraSeal {
		return errMissingSignature
	}

	// Validate signer list in extra data
	signersBytes := len(header.Extra) - extraVanity - extraSeal
	if !checkpoint && signersBytes != 0 {
		return errors.New("extra signers") // Non-checkpoint blocks shouldn't have signers
	}
	if checkpoint && signersBytes%common.AddressLength != 0 {
		return errors.New("invalid checkpoint signers") // Must be multiple of address length
	}

	// Mix digest must be empty (no fork protection in PoAT currently)
	if header.MixDigest != (common.Hash{}) {
		return errors.New("invalid mix digest")
	}

	// Uncle blocks are not allowed in PoA consensus
	if header.UncleHash != uncleHash {
		return errors.New("non empty uncle hash")
	}

	// Difficulty must be either in-turn (2) or out-of-turn (1)
	if number > 0 {
		if header.Difficulty == nil || (header.Difficulty.Cmp(diffInTurn) != 0 && header.Difficulty.Cmp(diffNoTurn) != 0) {
			return errors.New("invalid difficulty")
		}
	}

	// All basic checks passed, now verify parent-dependent fields
	return poat.verifyCascadingFields(chain, header, parents)
}

// verifyCascadingFields verifies all header fields that depend on parent blocks.
//
// This method performs validation that requires access to the parent block and
// blockchain state. It is called after basic header validation passes.
//
// Validations performed:
//   - Parent block existence and proper chain linkage
//   - Timestamp progression (must respect block period)
//   - Gas limit and usage constraints
//   - EIP-1559 compliance (if activated)
//   - Checkpoint signer list correctness
//   - Block signature verification
//
// Parameters:
//   - chain: Chain reader for accessing parent blocks and config
//   - header: The header being verified
//   - parents: Optional pre-fetched parent headers (for batch verification)
//
// Returns nil if all checks pass, or an error describing the failure.
func (poat *PoAT) verifyCascadingFields(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header) error {
	// Genesis block is always valid (no parent to verify against)
	number := header.Number.Uint64()
	if number == 0 {
		return nil
	}

	// Retrieve parent block (from cache or chain)
	var parent *types.Header
	if len(parents) > 0 {
		parent = parents[len(parents)-1]
	} else {
		parent = chain.GetHeader(header.ParentHash, number-1)
	}

	// Validate parent block exists and is properly linked
	if parent == nil || parent.Number.Uint64() != number-1 || parent.Hash() != header.ParentHash {
		return consensus.ErrUnknownAncestor
	}

	// Ensure sufficient time has passed since parent (respects block period)
	if parent.Time+poat.config.Period > header.Time {
		return errInvalidTimestamp
	}

	// Gas usage must not exceed gas limit
	if header.GasUsed > header.GasLimit {
		return fmt.Errorf("invalid gasUsed: have %d, gasLimit %d", header.GasUsed, header.GasLimit)
	}

	// Validate gas limit and EIP-1559 parameters based on fork status
	if !chain.Config().IsLondon(header.Number) {
		// Pre-EIP-1559: BaseFee must not be present
		if header.BaseFee != nil {
			return fmt.Errorf("invalid baseFee before fork: have %d, want <nil>", header.BaseFee)
		}
		// Verify gradual gas limit changes
		if err := misc.VerifyGaslimit(parent.GasLimit, header.GasLimit); err != nil {
			return err
		}
	} else if err := eip1559.VerifyEIP1559Header(chain.Config(), parent, header); err != nil {
		// Post-EIP-1559: Verify base fee and gas calculations
		return err
	}

	// Retrieve snapshot at parent block for validator set verification
	snap, err := poat.snapshot(chain, number-1, header.ParentHash, parents)
	if err != nil {
		return err
	}

	// Checkpoint blocks must have correct signer list in extra data
	if number%poat.config.Epoch == 0 {
		signers := make([]byte, len(snap.Signers)*common.AddressLength)
		for i, signer := range snap.signers() {
			copy(signers[i*common.AddressLength:], signer[:])
		}
		extraSuffix := len(header.Extra) - extraSeal
		if !bytes.Equal(header.Extra[extraVanity:extraSuffix], signers) {
			return errors.New("mismatching checkpoint signers")
		}
	}

	// Final verification: check the block's signature/seal
	return poat.verifySeal(chain, snap, header, parents)
}

// snapshot retrieves the authorization snapshot at a given point in the chain.
//
// This is a critical method that manages the snapshot cache and reconstruction.
// It attempts to find or build a snapshot containing the validator set and voting
// state at the specified block.
//
// Snapshot search strategy:
//   1. Check in-memory LRU cache for recent snapshots
//   2. Check disk storage for checkpoint snapshots
//   3. Find nearest checkpoint/genesis and rebuild by applying headers
//
// The method uses a sophisticated caching strategy to balance memory usage
// with performance, storing snapshots at regular intervals and keeping recent
// ones in memory.
//
// Parameters:
//   - chain: Chain reader for accessing blocks
//   - number: Block number to get snapshot for
//   - hash: Block hash at that number
//   - parents: Optional pre-fetched parent headers
//
// Returns the snapshot or an error if reconstruction fails.
func (poat *PoAT) snapshot(chain consensus.ChainHeaderReader, number uint64, hash common.Hash, parents []*types.Header) (*Snapshot, error) {
	// Validate inputs
	if chain == nil {
		return nil, errors.New("chain reader is nil")
	}
	if hash == (common.Hash{}) {
		return nil, errors.New("invalid hash")
	}

	var (
		headers []*types.Header
		snap    *Snapshot
	)

	// Search for snapshot in multiple locations
	for snap == nil {
		// 1. Check in-memory cache first (fastest)
		if s, ok := poat.recents.Get(hash); ok {
			if s != nil && s.Number == number && s.Hash == hash {
				snap = s
				log.Debug("Found snapshot in memory cache", "number", number, "hash", hash.Hex())
				break
			}
		}

		// 2. Check on-disk checkpoint storage
		if number%checkpointInterval == 0 {
			if s, err := loadSnapshot(poat.config, poat.signatures, poat.db, hash); err == nil {
				if s != nil && s.Number == number {
					log.Debug("Loaded snapshot from disk", "number", number, "hash", hash.Hex())
					snap = s
					break
				}
			} else {
				log.Debug("Failed to load snapshot from disk", "error", err)
			}
		}

		// 3. Handle genesis or checkpoint blocks by extracting validator list
		if number == 0 || (number%poat.config.Epoch == 0 && (len(headers) > params.FullImmutabilityThreshold || chain.GetHeaderByNumber(number-1) == nil)) {
			checkpoint := chain.GetHeaderByNumber(number)
			if checkpoint != nil {
				hash := checkpoint.Hash()

				// Extract signer list from checkpoint header extra data
				if len(checkpoint.Extra) < extraVanity+extraSeal {
					return nil, fmt.Errorf("invalid checkpoint extra data length: %d", len(checkpoint.Extra))
				}

				signersBytes := checkpoint.Extra[extraVanity : len(checkpoint.Extra)-extraSeal]
				if len(signersBytes)%common.AddressLength != 0 {
					return nil, fmt.Errorf("invalid signers data length: %d", len(signersBytes))
				}

				signers := make([]common.Address, len(signersBytes)/common.AddressLength)
				for i := 0; i < len(signers); i++ {
					copy(signers[i][:], signersBytes[i*common.AddressLength:])
				}

				// Handle empty signer list with fallback
				if len(signers) == 0 {
					log.Warn("No signers found in checkpoint", "number", number)
					// Use default signer if available
					if poat.signer != (common.Address{}) {
						signers = []common.Address{poat.signer}
						log.Info("Using default signer for genesis", "signer", poat.signer.Hex())
					}
				}

				snap = newSnapshot(poat.config, poat.signatures, number, hash, signers)
				if snap != nil {
					if err := snap.store(poat.db); err != nil {
						log.Warn("Failed to store checkpoint snapshot", "error", err)
					} else {
						log.Info("Stored checkpoint snapshot to disk", "number", number, "hash", hash.Hex(), "signers", len(signers))
					}
				}
				break
			}
		}

		// 4. No snapshot found, gather headers to reconstruct from nearest point
		var header *types.Header
		if len(parents) > 0 {
			header = parents[len(parents)-1]
			if header == nil || header.Hash() != hash || header.Number.Uint64() != number {
				return nil, consensus.ErrUnknownAncestor
			}
			parents = parents[:len(parents)-1]
		} else {
			header = chain.GetHeader(hash, number)
			if header == nil {
				return nil, consensus.ErrUnknownAncestor
			}
		}
		headers = append(headers, header)
		number, hash = number-1, header.ParentHash
	}

	// Validate that a snapshot was found or created
	if snap == nil {
		return nil, errors.New("failed to create or find snapshot")
	}

	// Apply pending headers to reconstruct current state
	if len(headers) > 0 {
		// Reverse headers to apply in chronological order
		for i := 0; i < len(headers)/2; i++ {
			headers[i], headers[len(headers)-1-i] = headers[len(headers)-1-i], headers[i]
		}

		appliedSnap, err := snap.apply(headers)
		if err != nil {
			return nil, fmt.Errorf("failed to apply headers: %v", err)
		}
		snap = appliedSnap
	}

	// Update in-memory cache with the final snapshot
	if snap != nil {
		poat.recents.Add(snap.Hash, snap)

		// Persist checkpoint snapshots to disk for recovery
		if snap.Number%checkpointInterval == 0 && len(headers) > 0 {
			if err := snap.store(poat.db); err != nil {
				log.Warn("Failed to store snapshot", "number", snap.Number, "error", err)
			} else {
				log.Debug("Stored voting snapshot to disk", "number", snap.Number, "hash", snap.Hash.Hex())
			}
		}
	}

	return snap, nil
}

// VerifyUncles implements consensus.Engine, rejecting all uncle blocks.
//
// In proof-of-authority consensus, uncle blocks have no meaning and provide
// no security benefits, so they are explicitly forbidden.
//
// Parameters:
//   - chain: Chain reader (unused)
//   - block: Block to check for uncles
//
// Returns an error if any uncles are present, nil otherwise.
func (poat *PoAT) VerifyUncles(chain consensus.ChainReader, block *types.Block) error {
	if len(block.Uncles()) > 0 {
		return errors.New("uncles not allowed")
	}
	return nil
}

// isSyncing detects whether the node is currently synchronizing with the network.
//
// This method checks if the local chain head is significantly behind current time,
// indicating the node is catching up with the network. During sync, some
// validation checks are relaxed to allow faster synchronization.
//
// A node is considered syncing if the chain head timestamp is more than 30 seconds
// behind the current time.
//
// Parameters:
//   - chain: Chain reader for accessing current head
//
// Returns true if syncing, false if fully synchronized.
func (poat *PoAT) isSyncing(chain consensus.ChainHeaderReader) bool {
	if chain == nil {
		return true // Safe default: assume syncing if no chain access
	}

	head := chain.CurrentHeader()
	if head == nil {
		return true // Safe default: assume syncing if no head
	}

	// Use 30 second threshold to determine sync status
	const syncThreshold = 30 * time.Second

	headTime := time.Unix(int64(head.Time), 0)
	timeSinceHead := time.Since(headTime)

	isSyncing := timeSinceHead > syncThreshold

	if isSyncing {
		log.Debug("Node is syncing",
			"headBlock", head.Number.Uint64(),
			"headTime", headTime,
			"timeSinceHead", timeSinceHead,
			"threshold", syncThreshold)
	}

	return isSyncing
}

// verifySeal verifies that the block's signature satisfies consensus requirements.
//
// This method performs the final validation step, checking:
//   - The signer is an authorized validator
//   - The signer hasn't signed too recently (respects rotation rules)
//   - The difficulty matches the signer's turn status
//
// During synchronization, signature verification is skipped to allow faster
// chain import from trusted peers.
//
// Parameters:
//   - chain: Chain reader for sync detection
//   - snap: Snapshot containing the authorized validator set
//   - header: Header whose seal to verify
//   - parents: Optional parent headers (unused)
//
// Returns nil if the seal is valid, or an error describing the failure.
func (poat *PoAT) verifySeal(chain consensus.ChainHeaderReader, snap *Snapshot, header *types.Header, parents []*types.Header) error {
	// Genesis block cannot be verified
	number := header.Number.Uint64()
	if number == 0 {
		return errUnknownBlock
	}

	// Skip expensive signature verification during sync for performance
	if poat.isSyncing(chain) {
		return nil // Accept block during synchronization
	}

	// Recover the signer's address from the block signature
	signer, err := ecrecover(header, poat.signatures)
	if err != nil {
		return err
	}

	// Verify signer is an authorized validator
	if _, ok := snap.Signers[signer]; !ok {
		return errUnauthorizedSigner
	}

	for seen, recent := range snap.Recents {
		if recent == signer {
			// Signer is among recents, only fail if the current block doesn't shift it out
			if limit := uint64(len(snap.Signers)/2 + 1); seen > number-limit {
				return errRecentlySigned
			}
		}
	}

	// Ensure that the difficulty corresponds to the turn-ness of the signer
	if !poat.fakeDiff {
		inturn := snap.inturn(number, signer)
		if inturn && header.Difficulty.Cmp(diffInTurn) != 0 {
			return errors.New("wrong difficulty")
		}
		if !inturn && header.Difficulty.Cmp(diffNoTurn) != 0 {
			return errors.New("wrong difficulty")
		}
	}
	return nil
}

// Prepare initializes the consensus fields of a block header before transaction execution.
//
// This implements the consensus.Engine interface. It sets up:
//   - Validator voting data (coinbase and nonce for authorize/deauthorize votes)
//   - Block difficulty based on the validator's turn in the schedule
//   - Extra data field with vanity prefix and space for signature
//   - Timestamp according to the configured block period
//
// Parameters:
//   - chain: Chain reader for accessing parent blocks and snapshots
//   - header: The block header to prepare
//
// Returns an error if preparation fails (e.g., missing parent block).
func (poat *PoAT) Prepare(chain consensus.ChainHeaderReader, header *types.Header) error {
	// If the block isn't a checkpoint, cast a random vote (good enough for now)
	header.Coinbase = common.Address{}
	header.Nonce = types.BlockNonce{}

	number := header.Number.Uint64()
	// Assemble the voting snapshot to check which votes make sense
	snap, err := poat.snapshot(chain, number-1, header.ParentHash, nil)
	if err != nil {
		return err
	}

	poat.lock.RLock()
	if number%poat.config.Epoch != 0 {
		// Gather all the proposals that make sense voting on
		addresses := make([]common.Address, 0, len(poat.proposals))
		for address, authorize := range poat.proposals {
			if snap.validVote(address, authorize) {
				addresses = append(addresses, address)
			}
		}
		// If there's pending proposals, cast a vote on them
		if len(addresses) > 0 {
			header.Coinbase = addresses[rand.Intn(len(addresses))]
			if poat.proposals[header.Coinbase] {
				copy(header.Nonce[:], nonceAuthVote)
			} else {
				copy(header.Nonce[:], nonceDropVote)
			}
		}
	}

	// Copy signer protected by mutex to avoid race condition
	signer := poat.signer
	poat.lock.RUnlock()

	// Set the correct difficulty
	header.Difficulty = calcDifficulty(snap, signer)

	// Ensure the extra data has all its components
	if len(header.Extra) < extraVanity {
		header.Extra = append(header.Extra, bytes.Repeat([]byte{0x00}, extraVanity-len(header.Extra))...)
	}
	header.Extra = header.Extra[:extraVanity]

	if number%poat.config.Epoch == 0 {
		for _, signer := range snap.signers() {
			header.Extra = append(header.Extra, signer[:]...)
		}
	}
	header.Extra = append(header.Extra, make([]byte, extraSeal)...)

	// Mix digest is reserved for now, set to empty
	header.MixDigest = common.Hash{}

	// Ensure the timestamp has the correct delay
	parent := chain.GetHeader(header.ParentHash, number-1)
	if parent == nil {
		return consensus.ErrUnknownAncestor
	}
	header.Time = parent.Time + poat.config.Period
	if header.Time < uint64(time.Now().Unix()) {
		header.Time = uint64(time.Now().Unix())
	}
	return nil
}

// Finalize implements consensus.Engine, finalizing block state.
//
// In PoAT (like other PoA protocols), there are no block rewards, so this method
// performs no state modifications. The state remains exactly as it was after
// transaction execution.
//
// Parameters:
//   - chain: Chain reader (unused in PoAT)
//   - header: Block header (unused in PoAT)
//   - state: State database (unchanged in PoAT)
//   - txs: Block transactions (unused in PoAT)
//   - uncles: Uncle blocks (always empty in PoAT)
//   - withdrawals: Validator withdrawals (unused in PoAT)
func (poat *PoAT) Finalize(chain consensus.ChainHeaderReader, header *types.Header, state *state.StateDB, txs []*types.Transaction, uncles []*types.Header, withdrawals []*types.Withdrawal) {
	// No block rewards in PoA, so the state remains as is
}

// FinalizeAndAssemble implements consensus.Engine, assembling the final block.
//
// This method finalizes the block state and creates the complete block structure
// ready for sealing (signing). It ensures no uncles or withdrawals are included,
// calculates the final state root, and assembles all components into a block.
//
// Parameters:
//   - chain: Chain reader for configuration
//   - header: Block header to finalize
//   - state: State database after transaction execution
//   - txs: Transactions included in the block
//   - uncles: Uncle blocks (must be empty for PoAT)
//   - receipts: Transaction receipts
//   - withdrawals: Validator withdrawals (not supported in PoAT)
//
// Returns the assembled block or an error if withdrawals are present.
func (poat *PoAT) FinalizeAndAssemble(chain consensus.ChainHeaderReader, header *types.Header, state *state.StateDB, txs []*types.Transaction, uncles []*types.Header, receipts []*types.Receipt, withdrawals []*types.Withdrawal) (*types.Block, error) {
	if len(withdrawals) > 0 {
		return nil, errors.New("poat does not support withdrawals")
	}

	// Finalize block state (no-op in PoAT)
	poat.Finalize(chain, header, state, txs, uncles, nil)

	// Calculate and assign the final state root
	header.Root = state.IntermediateRoot(chain.Config().IsEIP158(header.Number))

	// Assemble and return the final block for sealing
	return types.NewBlock(header, txs, nil, receipts, trie.NewStackTrie(nil)), nil
}

// Authorize injects a validator's signing credentials into the consensus engine.
//
// This method must be called to enable the node to produce and sign blocks.
// It stores the validator's address and signing function in a thread-safe manner.
//
// Parameters:
//   - signer: The Ethereum address of the authorized validator
//   - signFn: Callback function to sign block headers
func (poat *PoAT) Authorize(signer common.Address, signFn SignerFn) {
	poat.lock.Lock()
	defer poat.lock.Unlock()

	poat.signer = signer
	poat.signFn = signFn
}

// Seal attempts to create a sealed block using the local validator's signing credentials.
//
// This implements the consensus.Engine interface. The method:
//   1. Verifies the validator is authorized to sign
//   2. Checks the validator hasn't signed too recently (respects turn rotation)
//   3. Waits for the appropriate time slot (with random delay for out-of-turn)
//   4. Signs the block header and sends the sealed block to the results channel
//
// The sealing process runs asynchronously in a goroutine and can be aborted
// via the stop channel.
//
// Parameters:
//   - chain: Chain reader for accessing snapshots
//   - block: The block to seal (sign)
//   - results: Channel to send the sealed block to
//   - stop: Channel to signal abortion of the sealing process
//
// Returns an error if sealing cannot proceed, or nil if sealing was initiated.
func (poat *PoAT) Seal(chain consensus.ChainHeaderReader, block *types.Block, results chan<- *types.Block, stop <-chan struct{}) error {
	header := block.Header()

	// Genesis block cannot be sealed
	number := header.Number.Uint64()
	if number == 0 {
		return errUnknownBlock
	}
	// For 0-period chains, refuse to seal empty blocks (would waste CPU)
	if poat.config.Period == 0 && len(block.Transactions()) == 0 {
		return errors.New("sealing paused while waiting for transactions")
	}
	// Get signing credentials without holding lock during entire sealing
	poat.lock.RLock()
	signer, signFn := poat.signer, poat.signFn
	poat.lock.RUnlock()

	// Auto-authorize nếu chưa có signer
	if signer == (common.Address{}) {
		privateKeyHex := os.Getenv("VALIDATOR_PRIVATE_KEY")
		if privateKeyHex == "" {
			log.Error("No validator authorized and no private key provided")
			return errors.New("validator not authorized - no private key available")
		}

		if err := poat.authorizeFromEnv(privateKeyHex); err != nil {
			log.Error("Failed to authorize validator", "err", err)
			return fmt.Errorf("validator authorization failed: %v", err)
		}

		poat.lock.RLock()
		signer, signFn = poat.signer, poat.signFn
		poat.lock.RUnlock()
	}

	// Bail out if we're unauthorized to sign a block
	snap, err := poat.snapshot(chain, number-1, header.ParentHash, nil)
	if err != nil {
		return err
	}
	if _, authorized := snap.Signers[signer]; !authorized {
		return errUnauthorizedSigner
	}

	// Enforce validator rotation: prevent signing too frequently
	// This follows Clique's exact logic for recent signer checks
	for seen, recent := range snap.Recents {
		if recent == signer {
			// Signer is among recents, only wait if the current block doesn't shift it out
			if limit := uint64(len(snap.Signers)/2 + 1); number < limit || seen > number-limit {
				return errors.New("signed recently, must wait for others")
			}
		}
	}

	// Sweet, the protocol permits us to sign the block, wait for our time
	delay := time.Unix(int64(header.Time), 0).Sub(time.Now()) // nolint: gosimple
	if header.Difficulty.Cmp(diffNoTurn) == 0 {
		// It's not our turn explicitly to sign, delay it a bit
		wiggle := time.Duration(len(snap.Signers)/2+1) * wiggleTime
		delay += time.Duration(rand.Int63n(int64(wiggle)))

		log.Trace("Out-of-turn signing requested", "wiggle", common.PrettyDuration(wiggle))
	}
	// Sign all the things!
	sighash, err := signFn(accounts.Account{Address: signer}, accounts.MimetypeClique, PoTRLP(header))
	if err != nil {
		return err
	}
	copy(header.Extra[len(header.Extra)-extraSeal:], sighash)
	// Wait until sealing is terminated or delay timeout.
	log.Trace("Waiting for slot to sign and propagate", "delay", common.PrettyDuration(delay))
	go func() {
		select {
		case <-stop:
			return
		case <-time.After(delay):
		}

		select {
		case results <- block.WithSeal(header):
		default:
			log.Warn("Sealing result is not read by miner", "sealhash", SealHash(header))
		}
	}()

	return nil
}

// CalcDifficulty implements consensus.Engine, calculating block difficulty.
//
// In PoAT, difficulty is used to indicate whether a validator is producing a block
// during their designated turn (difficulty 2) or out of turn (difficulty 1).
// This doesn't affect mining like in PoW, but helps prioritize blocks.
//
// Parameters:
//   - chain: Chain reader for accessing snapshots
//   - time: Timestamp for the new block (unused in PoAT)
//   - parent: Parent block header
//
// Returns the calculated difficulty (2 for in-turn, 1 for out-of-turn).
func (poat *PoAT) CalcDifficulty(chain consensus.ChainHeaderReader, time uint64, parent *types.Header) *big.Int {
	snap, err := poat.snapshot(chain, parent.Number.Uint64(), parent.Hash(), nil)
	if err != nil {
		return nil
	}
	poat.lock.RLock()
	signer := poat.signer
	poat.lock.RUnlock()
	return calcDifficulty(snap, signer)
}

// calcDifficulty calculates the block difficulty based on validator turn.
//
// This helper function determines if the given signer is in-turn or out-of-turn
// for the next block and returns the appropriate difficulty value:
//   - diffInTurn (2): Validator's designated turn
//   - diffNoTurn (1): Not the validator's turn
//
// The difficulty helps the network prioritize in-turn blocks over out-of-turn
// blocks when multiple blocks compete at the same height.
//
// Parameters:
//   - snap: Snapshot containing the validator schedule
//   - signer: Address of the validator producing the block
//
// Returns the calculated difficulty value.
func calcDifficulty(snap *Snapshot, signer common.Address) *big.Int {
	if snap == nil {
		log.Error("Snapshot is nil in calcDifficulty")
		return new(big.Int).Set(diffNoTurn)
	}

	signers := snap.signers()
	if len(signers) == 0 {
		log.Warn("No signers for difficulty calculation")
		return new(big.Int).Set(diffNoTurn)
	}

	// Verify the signer is an authorized validator
	validSigner := false
	for _, s := range signers {
		if s == signer {
			validSigner = true
			break
		}
	}

	if !validSigner {
		log.Debug("Signer not authorized", "signer", signer.Hex())
		return new(big.Int).Set(diffNoTurn)
	}

	nextBlockNumber := snap.Number + 1

	// Check if this is the signer's turn in the round-robin schedule
	if snap.inturn(nextBlockNumber, signer) {
		log.Debug("In-turn difficulty assigned",
			"signer", signer.Hex(),
			"nextBlock", nextBlockNumber,
			"difficulty", 2)
		return new(big.Int).Set(diffInTurn) // Difficulty 2
	}

	log.Debug("Out-of-turn difficulty assigned",
		"signer", signer.Hex(),
		"nextBlock", nextBlockNumber,
		"difficulty", 1)
	return new(big.Int).Set(diffNoTurn) // Difficulty 1
}

// removeChallengeAtomic removes a challenge from the pool in a thread-safe manner.
//
// This method safely removes a challenge after it has been completed or expired.
//
// Parameters:
//   - hash: The transaction hash identifying the challenge to remove
func (poat *PoAT) removeChallengeAtomic(hash common.Hash) {
	poat.challengesLock.Lock()
	defer poat.challengesLock.Unlock()

	delete(poat.challenges, hash)

	log.Debug("Challenge removed",
		"hash", hash.Hex(),
		"remaining", len(poat.challenges))
}

// getChallengeAtomic retrieves a challenge from the pool in a thread-safe manner.
//
// This method safely accesses the challenge pool with read locking to prevent
// race conditions.
//
// Parameters:
//   - hash: The transaction hash identifying the challenge
//
// Returns the challenge and true if found, or nil and false if not found.
func (poat *PoAT) getChallengeAtomic(hash common.Hash) (*TracingChallenge, bool) {
	poat.challengesLock.RLock()
	defer poat.challengesLock.RUnlock()

	challenge, exists := poat.challenges[hash]
	return challenge, exists
}

// SealHash implements consensus.Engine, returning the hash of an unsealed header.
//
// This is a convenience wrapper around the package-level SealHash function.
//
// Parameters:
//   - header: The block header to hash
//
// Returns the seal hash used for signature generation/verification.
func (poat *PoAT) SealHash(header *types.Header) common.Hash {
	return SealHash(header)
}

// Close implements consensus.Engine, terminating any background threads.
//
// In the current PoAT implementation, there are no background threads that
// need explicit cleanup, so this is a no-op.
//
// Returns nil (never fails).
func (poat *PoAT) Close() error {
	return nil
}

// APIs returns the RPC APIs exposed by the PoAT consensus engine.
//
// This implements the consensus.Engine interface. It provides JSON-RPC endpoints
// for interacting with the PoAT consensus, including:
//   - Querying validator status and reputation
//   - Submitting and monitoring tracing challenges
//   - Viewing active proposals and voting
//   - Retrieving consensus statistics
//
// Parameters:
//   - chain: Chain reader for accessing blockchain state
//
// Returns a slice of RPC API descriptors, or nil if initialization fails.
func (poat *PoAT) APIs(chain consensus.ChainHeaderReader) []rpc.API {
	if chain == nil {
		log.Error("Cannot create PoAT APIs with nil chain")
		return nil
	}

	// Store chain reference for sync detection in API methods
	poat.chain = chain

	// Initialize the API service
	api := NewAPI(chain, poat)
	if api == nil {
		log.Error("Failed to create PoAT API")
		return nil
	}

	log.Info("PoAT APIs created successfully",
		"namespace", "poat",
		"version", "1.0",
		"initialized", api.initialized)

	return []rpc.API{{
		Namespace: "poat",
		Version:   "1.0",
		Service:   api,
		Public:    true,
	}}
}

// authorizeFromEnv securely authorizes a validator using an environment variable.
//
// This method provides a convenient way to authorize a validator node using a
// private key from an environment variable. It creates a restricted signing
// function that only allows consensus-related signatures.
//
// Security features:
//   - Validates private key format (64 hex characters)
//   - Strips optional "0x" prefix
//   - Creates signing function restricted to consensus operations only
//   - Validates account address matches before signing
//
// The generated signing function will reject any non-consensus signature
// requests, preventing misuse of the private key for other purposes.
//
// Parameters:
//   - privateKeyHex: Hexadecimal private key string (with or without "0x" prefix)
//
// Returns an error if the key is invalid or authorization fails.
func (poat *PoAT) authorizeFromEnv(privateKeyHex string) error {
	// Remove "0x" prefix if present
	if len(privateKeyHex) == 66 && privateKeyHex[:2] == "0x" {
		privateKeyHex = privateKeyHex[2:]
	}

	// Validate private key length (must be 64 hex characters)
	if len(privateKeyHex) != 64 {
		return errors.New("invalid private key length")
	}

	// Parse the hexadecimal private key
	privateKey, err := crypto.HexToECDSA(privateKeyHex)
	if err != nil {
		return fmt.Errorf("invalid private key: %v", err)
	}

	// Derive the validator's Ethereum address from the public key
	address := crypto.PubkeyToAddress(privateKey.PublicKey)

	// Create a restricted signing function for consensus operations only
	signFn := func(account accounts.Account, mimeType string, message []byte) ([]byte, error) {
		// Security: Only allow consensus signing (blocks)
		if mimeType != accounts.MimetypeClique {
			return nil, errors.New("only consensus signing allowed")
		}

		// Security: Verify the account address matches
		if account.Address != address {
			return nil, errors.New("account address mismatch")
		}

		// Sign the Keccak-256 hash of the message
		hash := crypto.Keccak256(message)
		return crypto.Sign(hash, privateKey)
	}

	// Authorize the validator with the secure signing function
	poat.Authorize(address, signFn)

	log.Info("Validator securely authorized", "address", address.Hex())
	return nil
}

// SealHash returns the hash of a block prior to it being sealed (signed).
//
// This hash is what validators actually sign when producing blocks. It includes
// all header fields except the signature itself. The hash is computed using
// Keccak-256 over the RLP-encoded header data.
//
// Parameters:
//   - header: The block header to hash
//
// Returns the 32-byte Keccak-256 hash used for signature generation.
func SealHash(header *types.Header) (hash common.Hash) {
	hasher := crypto.NewKeccakState()
	encodeSigHeader(hasher, header)
	hasher.Read(hash[:])
	return hash
}

// PoTRLP returns the RLP-encoded bytes of a header that need to be signed.
//
// This encoding is used for both signature generation (during sealing) and
// signature verification. It includes all header fields except the signature.
//
// Parameters:
//   - header: The block header to encode
//
// Returns the RLP-encoded byte representation ready for signing.
func PoTRLP(header *types.Header) []byte {
	b := new(bytes.Buffer)
	encodeSigHeader(b, header)
	return b.Bytes()
}

// SubmitTracingProof processes a validator's response to a tracing challenge.
//
// This method validates the proof, updates the validator's reputation metrics,
// and determines whether the proof meets quality standards. High-quality proofs
// (completed within time limits with sufficient detail) increase the validator's
// success rate, while poor-quality proofs are recorded but don't count as successes.
//
// Quality criteria:
//   - Completion time ≤ 3x expected time (difficulty * 1000ms)
//   - Number of trace steps ≥ challenge depth
//   - Valid signature (65 bytes)
//
// Parameters:
//   - proof: The tracing proof submitted by the validator
//
// Returns an error if the proof is invalid or the validator is not found.
func (poat *PoAT) SubmitTracingProof(proof *TracingProof) error {
	if proof == nil {
		return errors.New("nil proof")
	}

	log.Info("Processing REAL tracing proof submission",
		"validator", proof.Validator.Hex(),
		"txHash", proof.Challenge.TxHash.Hex(),
		"steps", len(proof.TraceSteps),
		"completionTime", proof.CompletionTime,
		"signatureLength", len(proof.Signature))

	poat.lock.Lock()
	defer poat.lock.Unlock()

	// Get latest snapshot với error handling
	var latestSnap *Snapshot
	for _, key := range poat.recents.Keys() {
		if snap, ok := poat.recents.Get(key); ok && snap != nil {
			if latestSnap == nil || snap.Number > latestSnap.Number {
				latestSnap = snap
			}
		}
	}

	if latestSnap == nil {
		return errors.New("no valid snapshot available")
	}

	// Validate validator exists
	validator, exists := latestSnap.Validators[proof.Validator]
	if !exists {
		return fmt.Errorf("validator %s not found in snapshot", proof.Validator.Hex())
	}

	// Update trace metrics
	validator.Reputation.TotalTraces++

	expectedTime := uint64(proof.Challenge.Difficulty) * 1000 // ms per difficulty
	qualityThreshold := expectedTime * 3                      // Allow 3x expected time

	isHighQuality := proof.CompletionTime <= qualityThreshold &&
		len(proof.TraceSteps) >= int(proof.Challenge.Depth) &&
		len(proof.Signature) == crypto.SignatureLength

	if isHighQuality {
		validator.Reputation.SuccessfulTraces++
		log.Info("REAL proof marked as high quality",
			"validator", proof.Validator.Hex(),
			"completionTime", proof.CompletionTime,
			"expectedTime", expectedTime,
			"steps", len(proof.TraceSteps))
	} else {
		log.Warn("REAL proof marked as poor quality",
			"validator", proof.Validator.Hex(),
			"completionTime", proof.CompletionTime,
			"expectedTime", expectedTime,
			"qualityThreshold", qualityThreshold,
			"steps", len(proof.TraceSteps))
	}

	validator.Reputation.LastActive = uint64(time.Now().Unix())

	// Update cache
	poat.recents.Add(latestSnap.Hash, latestSnap)

	log.Info("REAL tracing proof processed",
		"validator", proof.Validator.Hex(),
		"txHash", proof.Challenge.TxHash.Hex(),
		"totalTraces", validator.Reputation.TotalTraces,
		"successfulTraces", validator.Reputation.SuccessfulTraces,
		"successRate", fmt.Sprintf("%.2f%%",
			float64(validator.Reputation.SuccessfulTraces)/float64(validator.Reputation.TotalTraces)*100),
		"quality", map[bool]string{true: "HIGH", false: "POOR"}[isHighQuality])

	return nil
}

// SetTracer injects a transaction tracer into the PoAT consensus engine.
//
// This method allows external components to provide a tracer implementation
// that the consensus engine can use to generate tracing challenges for validators.
// The tracer is stored in a thread-safe manner.
//
// Parameters:
//   - tracer: The tracer implementation to use for transaction tracing
func (poat *PoAT) SetTracer(tracer RealTracer) {
	poat.lock.Lock()
	defer poat.lock.Unlock()
	poat.tracer = tracer
	log.Info("Real tracer injected into PoAT engine")
}

// GetTracer retrieves the current transaction tracer from the consensus engine.
//
// This method returns the tracer instance that was previously set via SetTracer.
// Access is thread-safe using read locking.
//
// Returns the current tracer, or nil if no tracer has been set.
func (poat *PoAT) GetTracer() RealTracer {
	poat.lock.RLock()
	defer poat.lock.RUnlock()
	return poat.tracer
}

// encodeSigHeader writes the RLP encoding of a header (excluding signature) to a writer.
//
// This function encodes all header fields that should be included in the signature,
// specifically excluding the signature itself from the Extra field. The encoding
// follows Ethereum's standard header format with PoAT-specific constraints.
//
// The function enforces that certain post-merge fields (withdrawals, blobs, beacon root)
// are not present, as PoAT doesn't support these features.
//
// Parameters:
//   - w: Writer to receive the RLP-encoded data
//   - header: Block header to encode
//
// Panics if the header contains unsupported fields or if encoding fails.
func encodeSigHeader(w io.Writer, header *types.Header) {
	// Prepare the list of fields to encode (all except signature)
	enc := []interface{}{
		header.ParentHash,
		header.UncleHash,
		header.Coinbase,
		header.Root,
		header.TxHash,
		header.ReceiptHash,
		header.Bloom,
		header.Difficulty,
		header.Number,
		header.GasLimit,
		header.GasUsed,
		header.Time,
		header.Extra[:len(header.Extra)-crypto.SignatureLength], // Exclude signature
		header.MixDigest,
		header.Nonce,
	}

	// Include EIP-1559 base fee if present
	if header.BaseFee != nil {
		enc = append(enc, header.BaseFee)
	}

	// Verify no post-merge fields are present (PoAT doesn't support these)
	if header.WithdrawalsHash != nil {
		panic("unexpected withdrawal hash value in poat")
	}
	if header.ExcessBlobGas != nil {
		panic("unexpected excess blob gas value in poat")
	}
	if header.BlobGasUsed != nil {
		panic("unexpected blob gas used value in poat")
	}
	if header.ParentBeaconRoot != nil {
		panic("unexpected parent beacon root value in poat")
	}

	// Encode to RLP
	if err := rlp.Encode(w, enc); err != nil {
		panic("can't encode: " + err.Error())
	}
}
