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
	"encoding/json"
	"fmt"
	"sync"
	"time"
	
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
)

// Database key prefix for persistent rate limit storage
var rateLimitPrefix = []byte("poat-rate-limit-")

// PersistentRateLimit manages per-validator rate limiting with database persistence.
// It caches rate limit data in memory and persists to database for durability across restarts.
type PersistentRateLimit struct {
	db    ethdb.Database
	cache map[common.Address]*ValidatorRateLimit
	lock  sync.RWMutex
}

// NewPersistentRateLimit creates a new persistent rate limiter instance.
func NewPersistentRateLimit(db ethdb.Database) *PersistentRateLimit {
	return &PersistentRateLimit{
		db:    db,
		cache: make(map[common.Address]*ValidatorRateLimit),
	}
}

// GetLimit retrieves the rate limit state for a validator.
// Returns cached data if available, otherwise loads from database.
// Creates a new rate limit entry if validator hasn't been seen before.
func (prl *PersistentRateLimit) GetLimit(validator common.Address) (*ValidatorRateLimit, error) {
	// Fast path: check cache with read lock
	prl.lock.RLock()
	if limit, exists := prl.cache[validator]; exists {
		prl.lock.RUnlock()
		return limit, nil
	}
	prl.lock.RUnlock()
	
	// Slow path: load from database with write lock
	prl.lock.Lock()
	defer prl.lock.Unlock()
	
	key := append(rateLimitPrefix, validator.Bytes()...)
	data, err := prl.db.Get(key)
	if err != nil {
		// First time seeing this validator - initialize new limit
		limit := &ValidatorRateLimit{
			WindowStart: time.Now(),
		}
		prl.cache[validator] = limit
		return limit, nil
	}
	
	var limit ValidatorRateLimit
	if err := json.Unmarshal(data, &limit); err != nil {
		return nil, err
	}
	
	prl.cache[validator] = &limit
	return &limit, nil
}

// UpdateLimit persists the validator's rate limit state to both cache and database.
func (prl *PersistentRateLimit) UpdateLimit(validator common.Address, limit *ValidatorRateLimit) error {
	prl.lock.Lock()
	defer prl.lock.Unlock()
	
	prl.cache[validator] = limit
	
	data, err := json.Marshal(limit)
	if err != nil {
		return err
	}
	
	key := append(rateLimitPrefix, validator.Bytes()...)
	return prl.db.Put(key, data)
}

// CheckAndUpdateLimit verifies if an action is allowed under rate limits and updates counters.
// Implements stricter rate limiting to prevent spam and abuse:
// - Challenges: 5 per hour maximum
// - Proofs: 50 per hour maximum with 1 second minimum interval
// - Automatic temporary ban after excessive violations
func (prl *PersistentRateLimit) CheckAndUpdateLimit(validator common.Address, actionType string) error {
	limit, err := prl.GetLimit(validator)
	if err != nil {
		return err
	}
	
	now := time.Now()
	
	// Reset sliding window after 1 hour
	if now.Sub(limit.WindowStart) > time.Hour {
		limit.ChallengeCount = 0
		limit.ProofCount = 0
		limit.WindowStart = now
		limit.PenaltyScore = 0
	}
	
	switch actionType {
	case "challenge":
		// Limit challenges to prevent spam attacks
		const maxChallengesPerHour = 5
		if limit.ChallengeCount >= maxChallengesPerHour {
			limit.PenaltyScore += 0.2
			if err := prl.UpdateLimit(validator, limit); err != nil {
				return err
			}
			return fmt.Errorf("challenge rate limit exceeded: %d/%d per hour", 
				limit.ChallengeCount, maxChallengesPerHour)
		}
		limit.ChallengeCount++
		
	case "proof":
		// Limit proof submissions to prevent network congestion
		const maxProofsPerHour = 50
		if limit.ProofCount >= maxProofsPerHour {
			limit.PenaltyScore += 0.1
			if err := prl.UpdateLimit(validator, limit); err != nil {
				return err
			}
			return fmt.Errorf("proof submission rate limit exceeded: %d/%d per hour", 
				limit.ProofCount, maxProofsPerHour)
		}
		limit.ProofCount++
		
		// Enforce minimum interval between consecutive proofs
		const minProofInterval = 1 * time.Second
		if !limit.LastChallenge.IsZero() && now.Sub(limit.LastChallenge) < minProofInterval {
			limit.PenaltyScore += 0.05
			if err := prl.UpdateLimit(validator, limit); err != nil {
				return err
			}
			return fmt.Errorf("proof submission too frequent: minimum %v between proofs", 
				minProofInterval)
		}
		limit.LastChallenge = now
	}
	
	// Temporary ban validators with excessive violations
	const maxPenaltyScore = 1.0
	if limit.PenaltyScore > maxPenaltyScore {
		log.Warn("Validator temporarily banned due to rate limit violations",
			"validator", validator.Hex(),
			"penaltyScore", limit.PenaltyScore)
		return fmt.Errorf("validator temporarily banned due to violations")
	}
	
	return prl.UpdateLimit(validator, limit)
}

// GlobalRateLimit enforces network-wide rate limits to prevent system-wide spam.
// Tracks challenges per block and per hour across all validators.
type GlobalRateLimit struct {
	challengesPerBlock map[uint64]int
	challengesPerHour  map[uint64]int
	lock              sync.RWMutex
}

// NewGlobalRateLimit creates a new global rate limiter instance.
func NewGlobalRateLimit() *GlobalRateLimit {
	return &GlobalRateLimit{
		challengesPerBlock: make(map[uint64]int),
		challengesPerHour:  make(map[uint64]int),
	}
}

// CheckGlobalChallengeLimit verifies if a challenge is allowed under global network limits.
// Implements two-tier limiting:
// - 20 challenges per block to prevent block congestion
// - 500 challenges per hour to prevent sustained attacks
func (grl *GlobalRateLimit) CheckGlobalChallengeLimit(blockNum uint64) error {
	grl.lock.Lock()
	defer grl.lock.Unlock()
	
	// Cleanup stale block entries (keep last 1000 blocks)
	for bn := range grl.challengesPerBlock {
		if blockNum > bn && blockNum - bn > 1000 {
			delete(grl.challengesPerBlock, bn)
		}
	}
	
	// Check per-block limit
	const maxChallengesPerBlock = 20
	if grl.challengesPerBlock[blockNum] >= maxChallengesPerBlock {
		return fmt.Errorf("global rate limit exceeded: %d challenges in block %d", 
			grl.challengesPerBlock[blockNum], blockNum)
	}
	
	// Check hourly limit
	currentHour := uint64(time.Now().Unix()) / 3600
	
	// Cleanup stale hour entries (keep last 24 hours)
	for hour := range grl.challengesPerHour {
		if currentHour > hour && currentHour - hour > 24 {
			delete(grl.challengesPerHour, hour)
		}
	}
	
	const maxChallengesPerHour = 500
	if grl.challengesPerHour[currentHour] >= maxChallengesPerHour {
		return fmt.Errorf("global hourly rate limit exceeded: %d challenges in hour", 
			grl.challengesPerHour[currentHour])
	}
	
	// Update counters
	grl.challengesPerBlock[blockNum]++
	grl.challengesPerHour[currentHour]++
	
	log.Debug("Global rate limit check passed",
		"blockNum", blockNum,
		"blockCount", grl.challengesPerBlock[blockNum],
		"hourCount", grl.challengesPerHour[currentHour])
	
	return nil
}

// GetStats returns current global rate limit statistics for monitoring and debugging.
func (grl *GlobalRateLimit) GetStats() map[string]interface{} {
	grl.lock.RLock()
	defer grl.lock.RUnlock()
	
	currentHour := uint64(time.Now().Unix()) / 3600
	
	return map[string]interface{}{
		"challengesThisHour": grl.challengesPerHour[currentHour],
		"activeBlocks":       len(grl.challengesPerBlock),
		"activeHours":        len(grl.challengesPerHour),
		"maxPerBlock":        20,
		"maxPerHour":         500,
	}
}