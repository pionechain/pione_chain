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
	"encoding/json"
	"time"
	"strings"   
	"strconv"
	"sync"      
	"fmt"    
	"errors" 

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
	"golang.org/x/exp/slices"
    
)

type Vote struct {
	Signer    common.Address `json:"signer"`   
	Block     uint64         `json:"block"`    
	Address   common.Address `json:"address"`   
	Authorize bool           `json:"authorize"` 
}

type Tally struct {
	Authorize bool `json:"authorize"`
	Votes     int  `json:"votes"`    
}

type sigLRU = lru.Cache[common.Hash, common.Address]

type Validator struct {
	Address     common.Address    `json:"address"`
	Reputation  ReputationMetrics `json:"reputation"`
	IsActive    bool              `json:"isActive"`  
	JoinedBlock uint64            `json:"joinedBlock"`
	LastSeen    uint64            `json:"lastSeen"`  
}

type SnapshotManager struct {
    poat     *PoAT
    lock    sync.RWMutex
    cache   map[string]*Snapshot
}

type Snapshot struct {
    config   *params.PoTConfig                   `json:"-"`        
    sigcache *sigLRU                             `json:"-"`        
    
    Number  uint64                      `json:"number"`  
    Hash    common.Hash                 `json:"hash"`   
    Signers map[common.Address]struct{} `json:"signers"`
    Recents map[uint64]common.Address   `json:"recents"` 
    Votes   []*Vote                     `json:"votes"`   
    Tally   map[common.Address]Tally    `json:"tally"`   
    
    // PoAT specific extensions
    Validators map[common.Address]*Validator     `json:"validators"`
    ActiveSet  []common.Address                  `json:"activeSet"`
    Challenges map[common.Hash]*TracingChallenge `json:"challenges"`
    Epoch      uint64                            `json:"epoch"`

    ValidatorNonces map[common.Address]uint64   `json:"validatorNonces"`
    ChallengeExpiry map[common.Hash]uint64      `json:"challengeExpiry"`
    challengeLock sync.RWMutex
}

type ReputationTier int

const (
    TierExcellent ReputationTier = iota 
    TierGood                           
    TierAverage                         
    TierPoor                            
    TierBanned                         
)


func NewSnapshotManager(poat *PoAT) *SnapshotManager {
    return &SnapshotManager{
        poat:   poat,
        cache: make(map[string]*Snapshot),
    }
}

func (s *Snapshot) validate() error {
    if s == nil {
        return errors.New("snapshot is nil")
    }
    if s.config == nil {
        return errors.New("snapshot config is nil")
    }
    if s.sigcache == nil {
        return errors.New("snapshot sigcache is nil")
    }
    if s.Signers == nil {
        return errors.New("signers map is nil")
    }
    if s.Validators == nil {
        return errors.New("validators map is nil")
    }
    if s.ActiveSet == nil {
        s.ActiveSet = make([]common.Address, 0)
    }
    if s.Challenges == nil {
        s.Challenges = make(map[common.Hash]*TracingChallenge) 
    }
    if s.ValidatorNonces == nil {
        s.ValidatorNonces = make(map[common.Address]uint64) 
    }
    if s.ChallengeExpiry == nil {
        s.ChallengeExpiry = make(map[common.Hash]uint64) 
    }
    return nil
}

func newSnapshot(config *params.PoTConfig, sigcache *sigLRU, number uint64, hash common.Hash, signers []common.Address) *Snapshot {
    if config == nil {
        log.Error("PoAT config is nil in newSnapshot")
        return nil
    }
    if sigcache == nil {
        log.Error("Signature cache is nil in newSnapshot")
        return nil
    }
    
    snap := &Snapshot{
        config:   config,
        sigcache: sigcache,
        Number:   number,
        Hash:     hash,
        Signers:  make(map[common.Address]struct{}),
        Recents:  make(map[uint64]common.Address),
        Votes:    nil, // Initialize as nil like Clique
        Tally:    make(map[common.Address]Tally),
        
        // PoAT specific - Enhanced initialization
        Validators:      make(map[common.Address]*Validator),
        ActiveSet:       make([]common.Address, 0),
        Challenges:      make(map[common.Hash]*TracingChallenge),
        Epoch:           number / config.Epoch,
        ValidatorNonces: make(map[common.Address]uint64),
        ChallengeExpiry: make(map[common.Hash]uint64),
    }

    validSigners := 0
    for _, signer := range signers {
        if signer == (common.Address{}) {
            log.Warn("Skipping zero address signer")
            continue
        }
        
        snap.Signers[signer] = struct{}{}

        validator := &Validator{
            Address:     signer,
            Reputation:  ReputationMetrics{
                UptimeScore:  1.0,
                LatencyScore: 1.0,
                TotalBlocks:  0,
                ValidBlocks:  0,
                TotalTraces:  0,
                SuccessfulTraces: 0,
                LastActive:  number,
            },
            IsActive:    true,
            JoinedBlock: number,
            LastSeen:    number,
        }
        
        snap.Validators[signer] = validator
        snap.ActiveSet = append(snap.ActiveSet, signer)
        validSigners++
    }
    
    log.Info("Snapshot created", 
        "number", number,
        "hash", hash.Hex(),
        "signers", validSigners,
        "validators", len(snap.Validators),
        "activeSet", len(snap.ActiveSet))

    if len(snap.Signers) == 0 {
        log.Error("Created snapshot with no signers", "number", number)
        return nil
    }
    
    return snap
}

func (sm *SnapshotManager) addToCache(key string, snap *Snapshot) {
    maxCacheSize := 100
    
    if len(sm.cache) >= maxCacheSize {

        oldestKey := ""
        oldestNumber := uint64(^uint64(0)) 
        
        for k := range sm.cache {

            parts := strings.Split(k, "-")
            if len(parts) >= 1 {
                if num, err := strconv.ParseUint(parts[0], 10, 64); err == nil {
                    if num < oldestNumber {
                        oldestNumber = num
                        oldestKey = k
                    }
                }
            }
        }
        
        if oldestKey != "" {
            delete(sm.cache, oldestKey)
        }
    }
    
    sm.cache[key] = snap.copy()  
}   

func (sm *SnapshotManager) GetSnapshot(chain consensus.ChainHeaderReader, number uint64, hash common.Hash) (*Snapshot, error) {
    if sm == nil {
        return nil, errors.New("snapshot manager is nil")
    }
    if chain == nil {
        return nil, errors.New("chain reader is nil")
    }
    if hash == (common.Hash{}) {
        return nil, errors.New("invalid hash")
    }
    
    cacheKey := fmt.Sprintf("%d-%s", number, hash.Hex())

    sm.lock.RLock()
    if cached, exists := sm.cache[cacheKey]; exists && cached != nil {
        sm.lock.RUnlock()
        log.Debug("Snapshot found in cache", "key", cacheKey)
        return cached.copy(), nil
    }
    sm.lock.RUnlock()
    
    sm.lock.Lock()
    defer sm.lock.Unlock()
    
    if cached, exists := sm.cache[cacheKey]; exists && cached != nil {
        return cached.copy(), nil
    }

    snap, err := sm.poat.snapshot(chain, number, hash, nil)
    if err != nil {
        return nil, fmt.Errorf("failed to create snapshot: %v", err)
    }
    
    if snap == nil {
        return nil, errors.New("snapshot creation returned nil")
    }

    sm.addToCache(cacheKey, snap)
    
    log.Debug("Snapshot created and cached", 
        "key", cacheKey,
        "signers", len(snap.Signers),
        "validators", len(snap.Validators))
    
    return snap.copy(), nil
}

func loadSnapshot(config *params.PoTConfig, sigcache *sigLRU, db ethdb.Database, hash common.Hash) (*Snapshot, error) {
	blob, err := db.Get(append(rawdb.CliqueSnapshotPrefix, hash[:]...))
	if err != nil {
		return nil, err
	}
	snap := new(Snapshot)
	if err := json.Unmarshal(blob, snap); err != nil {
		return nil, err
	}
	snap.config = config
	snap.sigcache = sigcache
	return snap, nil
}

func (s *Snapshot) store(db ethdb.Database) error {
	blob, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return db.Put(append(rawdb.CliqueSnapshotPrefix, s.Hash[:]...), blob)
}

func (s *Snapshot) copy() *Snapshot {

    if s == nil {
        log.Error("Cannot copy nil snapshot")
        return nil
    }

    cpy := &Snapshot{
        config:   s.config,
        sigcache: s.sigcache,
        Number:   s.Number,
        Hash:     s.Hash,
        Signers:  make(map[common.Address]struct{}),
        Recents:  make(map[uint64]common.Address),
        Votes:    make([]*Vote, len(s.Votes)),
        Tally:    make(map[common.Address]Tally),
        
        Validators:      make(map[common.Address]*Validator),
        ActiveSet:       make([]common.Address, len(s.ActiveSet)),
        Challenges:      make(map[common.Hash]*TracingChallenge),
        Epoch:           s.Epoch,
        ValidatorNonces: make(map[common.Address]uint64),
        ChallengeExpiry: make(map[common.Hash]uint64),
    }
    
    if s.Signers != nil {
        for signer := range s.Signers {
            cpy.Signers[signer] = struct{}{}
        }
    }
    
    if s.Recents != nil {
        for block, signer := range s.Recents {
            cpy.Recents[block] = signer
        }
    }
    
    if s.Tally != nil {
        for address, tally := range s.Tally {
            cpy.Tally[address] = tally
        }
    }

    if s.Votes != nil {
        copy(cpy.Votes, s.Votes)
    }
    
    if s.Validators != nil {
        for addr, validator := range s.Validators {
            if validator != nil {
                cpy.Validators[addr] = &Validator{
                    Address:     validator.Address,
                    Reputation:  validator.Reputation, 
                    IsActive:    validator.IsActive,
                    JoinedBlock: validator.JoinedBlock,
                    LastSeen:    validator.LastSeen,
                }
            }
        }
    }
    
    if s.ActiveSet != nil {
        copy(cpy.ActiveSet, s.ActiveSet)
    }

    if s.Challenges != nil {
        for hash, challenge := range s.Challenges {
            if challenge != nil {
                cpy.Challenges[hash] = &TracingChallenge{
                    TxHash:     challenge.TxHash,
                    Depth:      challenge.Depth,
                    Timestamp:  challenge.Timestamp,
                    Difficulty: challenge.Difficulty,
                }
            }
        }
    }

    if s.ValidatorNonces != nil {
        for addr, nonce := range s.ValidatorNonces {
            cpy.ValidatorNonces[addr] = nonce
        }
    }

    if s.ChallengeExpiry != nil {
        for hash, expiry := range s.ChallengeExpiry {
            cpy.ChallengeExpiry[hash] = expiry
        }
    }
    
    return cpy
}

func (s *Snapshot) validVote(address common.Address, authorize bool) bool {
	_, signer := s.Signers[address]
	return (signer && !authorize) || (!signer && authorize)
}

func (s *Snapshot) cast(address common.Address, authorize bool) bool {

	if !s.validVote(address, authorize) {
		return false
	}
	if old, ok := s.Tally[address]; ok {
		old.Votes++
		s.Tally[address] = old
	} else {
		s.Tally[address] = Tally{Authorize: authorize, Votes: 1}
	}
	return true
}

func (s *Snapshot) getReputationTier(address common.Address) ReputationTier {

    if err := s.validate(); err != nil {
        log.Error("Invalid snapshot in getReputationTier", "error", err)
        return TierBanned
    }
    
    if address == (common.Address{}) {
        log.Debug("Zero address passed to getReputationTier")
        return TierBanned
    }
    
    score := s.getValidatorReputation(address)
    
    switch {
    case score >= 90.0:
        return TierExcellent  
    case score >= 70.0:
        return TierGood    
    case score >= 50.0:
        return TierAverage   
    case score >= 30.0:
        return TierPoor      
    default:
        return TierBanned     
    }
}

func (s *Snapshot) uncast(address common.Address, authorize bool) bool {

	tally, ok := s.Tally[address]
	if !ok {
		return false
	}

	if tally.Authorize != authorize {
		return false
	}

	if tally.Votes > 1 {
		tally.Votes--
		s.Tally[address] = tally
	} else {
		delete(s.Tally, address)
	}
	return true
}

func (s *Snapshot) apply(headers []*types.Header) (*Snapshot, error) {

	if len(headers) == 0 {
		return s, nil
	}

	for i := 0; i < len(headers)-1; i++ {
		if headers[i+1].Number.Uint64() != headers[i].Number.Uint64()+1 {
			return nil, errInvalidVotingChain
		}
	}
	if headers[0].Number.Uint64() != s.Number+1 {
		return nil, errInvalidVotingChain
	}

	snap := s.copy()

	var (
		start  = time.Now()
		logged = time.Now()
	)
	for i, header := range headers {

		number := header.Number.Uint64()
		if number%s.config.Epoch == 0 {
			snap.Votes = nil
			snap.Tally = make(map[common.Address]Tally)
			snap.Epoch = number / s.config.Epoch
		}

		if limit := uint64(len(snap.Signers)/2 + 1); number >= limit {
			delete(snap.Recents, number-limit)
		}

		signer, err := ecrecover(header, s.sigcache)
		if err != nil {
			return nil, err
		}
		if _, ok := snap.Signers[signer]; !ok {
			return nil, errUnauthorizedSigner
		}
		for _, recent := range snap.Recents {
			if recent == signer {
				return nil, errRecentlySigned
			}
		}
		snap.Recents[number] = signer

		snap.updateValidatorMetrics(signer, header, true)

		for i, vote := range snap.Votes {
			if vote.Signer == signer && vote.Address == header.Coinbase {

				snap.uncast(vote.Address, vote.Authorize)

				snap.Votes = append(snap.Votes[:i], snap.Votes[i+1:]...)
				break
			}
		}

        var authorize bool
        switch {
        case bytes.Equal(header.Nonce[:], nonceAuthVote):
            authorize = true
        case bytes.Equal(header.Nonce[:], nonceDropVote):
            authorize = false
        default:
            return nil, errInvalidVote  
        }

        if snap.cast(header.Coinbase, authorize) {
            snap.Votes = append(snap.Votes, &Vote{
                Signer:    signer,
                Block:     number,
                Address:   header.Coinbase,
                Authorize: authorize,
            })
        }

		if tally := snap.Tally[header.Coinbase]; tally.Votes > len(snap.Signers)/2 {
			if tally.Authorize {
				snap.Signers[header.Coinbase] = struct{}{}
				snap.addValidator(header.Coinbase, number)
			} else {
				delete(snap.Signers, header.Coinbase)
				snap.removeValidator(header.Coinbase)

				if limit := uint64(len(snap.Signers)/2 + 1); number >= limit {
					delete(snap.Recents, number-limit)
				}
				for i := 0; i < len(snap.Votes); i++ {
					if snap.Votes[i].Signer == header.Coinbase {

						snap.uncast(snap.Votes[i].Address, snap.Votes[i].Authorize)

						snap.Votes = append(snap.Votes[:i], snap.Votes[i+1:]...)

						i--
					}
				}
			}

			for i := 0; i < len(snap.Votes); i++ {
				if snap.Votes[i].Address == header.Coinbase {
					snap.Votes = append(snap.Votes[:i], snap.Votes[i+1:]...)
					i--
				}
			}
			delete(snap.Tally, header.Coinbase)
		}

		if number%activeSetUpdateInterval == 0 {
			snap.updateActiveSet()
		}

		if time.Since(logged) > 8*time.Second {
			log.Info("Reconstructing voting history", "processed", i, "total", len(headers), "elapsed", common.PrettyDuration(time.Since(start)))
			logged = time.Now()
		}
	}
	if time.Since(start) > 8*time.Second {
		log.Info("Reconstructed voting history", "processed", len(headers), "elapsed", common.PrettyDuration(time.Since(start)))
	}
	snap.Number += uint64(len(headers))
	snap.Hash = headers[len(headers)-1].Hash()

	return snap, nil
}

func (s *Snapshot) signers() []common.Address {
	sigs := make([]common.Address, 0, len(s.Signers))
	for sig := range s.Signers {
		sigs = append(sigs, sig)
	}
	slices.SortFunc(sigs, common.Address.Cmp)
	return sigs
}

func (s *Snapshot) inturn(number uint64, signer common.Address) bool {
	signers, offset := s.signers(), 0
	for offset < len(signers) && signers[offset] != signer {
		offset++
	}
	return (number % uint64(len(signers))) == uint64(offset)
}


func (s *Snapshot) validateState() error {
    if s == nil {
        return errors.New("snapshot is nil")
    }
    
    if s.Signers == nil {
        return errors.New("signers map is nil")
    }
    
    if s.Validators == nil {
        return errors.New("validators map is nil")
    }
    
    if len(s.Signers) == 0 {
        log.Warn("Snapshot has no signers", "number", s.Number, "hash", s.Hash.Hex())
    }

    for addr := range s.Signers {
        if _, exists := s.Validators[addr]; !exists {
            log.Warn("Signer not in validators", "signer", addr.Hex())
        }
    }
    
    return nil
}

func (s *Snapshot) updateValidatorMetrics(signer common.Address, header *types.Header, successful bool) {

    if err := s.validate(); err != nil {
        log.Error("Cannot update metrics on invalid snapshot", "error", err)
        return
    }
    
    if header == nil {
        log.Error("Header is nil in updateValidatorMetrics")
        return
    }
    
    if signer == (common.Address{}) {
        log.Error("Zero address signer in updateValidatorMetrics")
        return
    }
    
    validator, exists := s.Validators[signer]
    if !exists {

        validator = &Validator{
            Address:     signer,
            Reputation:  ReputationMetrics{
                UptimeScore:  1.0,
                LatencyScore: 1.0,
                TotalBlocks:  0,
                ValidBlocks:  0,
                TotalTraces:  0,
                SuccessfulTraces: 0,
                LastActive:  header.Number.Uint64(),
            },
            IsActive:    true,
            JoinedBlock: header.Number.Uint64(),
            LastSeen:    header.Number.Uint64(),
        }
        s.Validators[signer] = validator
        log.Info("Created new validator", "address", signer.Hex())
    }
    
    if validator == nil {
        log.Error("Validator is nil after creation", "address", signer.Hex())
        return
    }
    
    validator.Reputation.TotalBlocks++
    if successful {
        validator.Reputation.ValidBlocks++
    }
    validator.LastSeen = header.Number.Uint64()
    
    blocksSinceJoin := header.Number.Uint64() - validator.JoinedBlock
    numSigners := len(s.Signers)

    if blocksSinceJoin > 0 && numSigners > 0 {
        expectedBlocks := blocksSinceJoin / uint64(numSigners)
        
        if expectedBlocks > 0 {

            uptimeRatio := float64(validator.Reputation.TotalBlocks) / float64(expectedBlocks)
            
            if uptimeRatio > 1.0 {
                validator.Reputation.UptimeScore = 1.0
            } else {
                validator.Reputation.UptimeScore = uptimeRatio
            }
        } else {

            log.Debug("Too early to calculate uptime", 
                "validator", signer.Hex(),
                "blocksSinceJoin", blocksSinceJoin,
                "numSigners", numSigners)
        }
    } else {
        log.Debug("Insufficient data for uptime calculation",
            "validator", signer.Hex(),
            "blocksSinceJoin", blocksSinceJoin,
            "numSigners", numSigners)
    }

    log.Debug("Validator metrics updated",
        "validator", signer.Hex(),
        "totalBlocks", validator.Reputation.TotalBlocks,
        "validBlocks", validator.Reputation.ValidBlocks,
        "uptimeScore", validator.Reputation.UptimeScore)
}

func (s *Snapshot) addValidator(address common.Address, blockNumber uint64) {
	if _, exists := s.Validators[address]; !exists {
		s.Validators[address] = &Validator{
			Address:     address,
			Reputation:  ReputationMetrics{UptimeScore: 0.5, LatencyScore: 0.5},
			IsActive:    true,
			JoinedBlock: blockNumber,
			LastSeen:    blockNumber,
		}
	}
}

func (s *Snapshot) removeValidator(address common.Address) {
	if validator, exists := s.Validators[address]; exists {
		validator.IsActive = false
	}

	for i, addr := range s.ActiveSet {
		if addr == address {
			s.ActiveSet = append(s.ActiveSet[:i], s.ActiveSet[i+1:]...)
			break
		}
	}
}

func (s *Snapshot) AtomicUpdate(updates func(*Snapshot) error) error {

    testCopy := s.copy()

    if err := updates(testCopy); err != nil {
        return err
    }

    s.ValidatorNonces = testCopy.ValidatorNonces
    s.Validators = testCopy.Validators
    s.Challenges = testCopy.Challenges
    s.ChallengeExpiry = testCopy.ChallengeExpiry
    
    return nil
}

func (s *Snapshot) updateValidatorAtomically(validator common.Address, nonce uint64, reputationUpdate func(*ReputationMetrics)) error {
    return s.AtomicUpdate(func(snap *Snapshot) error {
        // Update nonce
        snap.ValidatorNonces[validator] = nonce

        if val, exists := snap.Validators[validator]; exists {
            reputationUpdate(&val.Reputation)
            val.LastSeen = snap.Number
        }
        
        return nil
    })
}

func (s *Snapshot) updateActiveSet() {
    if err := s.validateState(); err != nil {
        log.Error("Invalid snapshot state in updateActiveSet", "err", err)
        return
    }

    if len(s.Validators) == 1 {
        for addr, validator := range s.Validators {
            if validator.IsActive {
                s.ActiveSet = []common.Address{addr}
                log.Info("Single validator active set", "validator", addr.Hex())
                return
            }
        }
    }
    
    type validatorScore struct {
        address common.Address
        score   float64
    }

    var candidates []validatorScore
    for addr, validator := range s.Validators {
        if !validator.IsActive {
            continue
        }
        
        score := validator.Reputation.CalculateScore()
        
        const minScore = 30.0  
        if score >= minScore {
            candidates = append(candidates, validatorScore{
                address: addr,
                score:   score,
            })
        } else {
            log.Debug("Validator below minimum score",
                "address", addr.Hex(),
                "score", score,
                "minimum", minScore)
        }
    }

    slices.SortFunc(candidates, func(a, b validatorScore) int {
        if a.score > b.score {
            return -1
        }
        if a.score < b.score {
            return 1
        }
        return bytes.Compare(a.address.Bytes(), b.address.Bytes())
    })
    
    maxActive := int(s.config.MaxCandidates)
    if len(candidates) > maxActive {
        candidates = candidates[:maxActive]
    }
    
    s.ActiveSet = make([]common.Address, 0, len(candidates))
    for _, candidate := range candidates {
        s.ActiveSet = append(s.ActiveSet, candidate.address)
    }
    
    log.Info("Active set updated (deterministic)",
        "size", len(s.ActiveSet),
        "maxAllowed", maxActive,
        "totalValidators", len(s.Validators),
        "belowThreshold", len(s.Validators) - len(candidates))
}

func (s *Snapshot) isEligible(validator *Validator) bool {
    if validator == nil || !validator.IsActive {
        return false
    }
    
    score := validator.Reputation.CalculateScore()
    tier := s.getReputationTier(validator.Address)

    switch tier {
    case TierExcellent, TierGood:
        return true
    case TierAverage:
        return score >= 50.0
    case TierPoor:
        return score >= 40.0
    case TierBanned:
        return false
    default:
        return score >= 30.0 
    }
}

func (s *Snapshot) getTracingChallengeFrequency(address common.Address) int {
    tier := s.getReputationTier(address)
    
    switch tier {
    case TierExcellent:
        return 1 
    case TierGood:
        return 3 
    case TierAverage:
        return 5 
    case TierPoor:
        return 10
    case TierBanned:
        return 0 
    default:
        return 5
    }
}

func (s *Snapshot) getTracingDifficulty(address common.Address) uint8 {
    tier := s.getReputationTier(address)
    
    switch tier {
    case TierExcellent:
        return 3 
    case TierGood:
        return 5 
    case TierAverage:
        return 7
    case TierPoor:
        return 9 
    case TierBanned:
        return 10 
    default:
        return 5
    }
}

func (s *Snapshot) applyReputationPunishment(address common.Address, violationType string) {
    validator, exists := s.Validators[address]
    if !exists {
        return
    }
    
    switch violationType {
    case "missed_block":
        validator.Reputation.UptimeScore *= 0.95
        
    case "invalid_trace":
        if validator.Reputation.TotalTraces > 0 {
            validator.Reputation.SuccessfulTraces = uint64(float64(validator.Reputation.SuccessfulTraces) * 0.9)
        }
        
    case "timeout_trace":
        validator.Reputation.LatencyScore *= 0.9
        
    case "malicious_behavior":
        validator.Reputation.UptimeScore *= 0.5
        validator.Reputation.LatencyScore *= 0.5
        if validator.Reputation.TotalTraces > 0 {
            validator.Reputation.SuccessfulTraces = uint64(float64(validator.Reputation.SuccessfulTraces) * 0.5)
        }
    }
    
    log.Warn("Reputation punishment applied", 
        "validator", address.Hex(),
        "violation", violationType,
        "new_score", validator.Reputation.CalculateScore())
}

func (s *Snapshot) applyReputationBonus(address common.Address, bonusType string) {
    validator, exists := s.Validators[address]
    if !exists {
        return
    }
    
    switch bonusType {
    case "excellent_trace":
        validator.Reputation.LatencyScore = min(1.0, validator.Reputation.LatencyScore*1.05)
        
    case "consistent_performance":
        validator.Reputation.UptimeScore = min(1.0, validator.Reputation.UptimeScore*1.02)
        
    case "fast_response":
        validator.Reputation.LatencyScore = min(1.0, validator.Reputation.LatencyScore*1.03)
    }
}

func min(a, b float64) float64 {
    if a < b {
        return a
    }
    return b
}

func (s *Snapshot) getValidatorReputation(address common.Address) float64 {
    if s == nil {
        log.Error("Snapshot is nil in getValidatorReputation")
        return 0.0
    }
    
    if s.Validators == nil {
        log.Error("Validators map is nil")
        return 0.0
    }
    
    if address == (common.Address{}) {
        log.Debug("Zero address passed to getValidatorReputation")
        return 0.0
    }
    
    validator, exists := s.Validators[address]
    if !exists {
        log.Debug("Validator not found", "address", address.Hex())
        return 0.0
    }
    
    if validator == nil {
        log.Error("Validator is nil", "address", address.Hex())
        return 0.0
    }
    
    score := validator.Reputation.CalculateScore()
    log.Debug("Calculated reputation", 
        "address", address.Hex(),
        "score", score,
        "totalBlocks", validator.Reputation.TotalBlocks,
        "totalTraces", validator.Reputation.TotalTraces)
    
    return score
}

func (s *Snapshot) isActiveValidator(address common.Address) bool {
    if s == nil {
        log.Error("Snapshot is nil in isActiveValidator")
        return false
    }
    
    if s.ActiveSet == nil {
        log.Error("ActiveSet is nil")
        return false
    }
    
    if address == (common.Address{}) {
        return false
    }
    
    for _, active := range s.ActiveSet {
        if active == address {
            log.Debug("Validator is active", "address", address.Hex())
            return true
        }
    }
    
    log.Debug("Validator is not active", 
        "address", address.Hex(),
        "activeSetSize", len(s.ActiveSet))
    return false
}

func (s *Snapshot) addTracingChallenge(challenge *TracingChallenge) error {

    if s == nil {
        return errors.New("cannot add challenge to nil snapshot")
    }
    if challenge == nil {
        return errors.New("cannot add nil challenge")
    }

    s.challengeLock.Lock()
    defer s.challengeLock.Unlock()

    if err := s.validateChallengesState(); err != nil {
        return fmt.Errorf("invalid snapshot: %v", err)
    }

    if s.Challenges == nil {
        s.Challenges = make(map[common.Hash]*TracingChallenge)
    }
    if s.ChallengeExpiry == nil {
        s.ChallengeExpiry = make(map[common.Hash]uint64)
    }
    
    hash := common.BytesToHash(challenge.TxHash[:])

    if existing, exists := s.Challenges[hash]; exists {
        log.Warn("Challenge already exists", 
            "hash", hash.Hex(),
            "existing_timestamp", existing.Timestamp,
            "new_timestamp", challenge.Timestamp)
        return fmt.Errorf("challenge already exists: %s", hash.Hex())
    }

    currentTime := challenge.Timestamp
    s.cleanupExpiredChallengesUnsafe(currentTime)

    const maxChallenges = 1000
    if len(s.Challenges) >= maxChallenges {
        return fmt.Errorf("too many challenges: %d", len(s.Challenges))
    }
    
    s.Challenges[hash] = &TracingChallenge{
        TxHash:     challenge.TxHash,
        Depth:      challenge.Depth,
        Timestamp:  challenge.Timestamp,
        Difficulty: challenge.Difficulty,
    }
    
    s.ChallengeExpiry[hash] = challenge.Timestamp + 1800
    
    log.Info("Challenge added to snapshot", 
        "hash", hash.Hex(),
        "txHash", challenge.TxHash.Hex(),
        "total_challenges", len(s.Challenges))
    
    return nil
}

func (s *Snapshot) validateChallengesState() error {

    if s.config == nil {
        return errors.New("snapshot config is nil")
    }
    return nil
}

func (s *Snapshot) cleanupExpiredChallengesUnsafe(currentTime uint64) {

    if s.Challenges == nil || s.ChallengeExpiry == nil {
        return
    }
    
    expiredHashes := make([]common.Hash, 0)
    
    for hash, expiry := range s.ChallengeExpiry {
        if currentTime > expiry {
            expiredHashes = append(expiredHashes, hash)
        }
    }
    
    for _, hash := range expiredHashes {
        delete(s.Challenges, hash)
        delete(s.ChallengeExpiry, hash)
    }
    
    if len(expiredHashes) > 0 {
        log.Debug("Cleaned up expired challenges", 
            "removed", len(expiredHashes),
            "remaining", len(s.Challenges))
    }
}


func (s *Snapshot) getActiveChallenges() []*TracingChallenge {
    if s == nil {
        return []*TracingChallenge{}
    }
    
    s.challengeLock.RLock()
    defer s.challengeLock.RUnlock()
    
    if s.Challenges == nil {
        return []*TracingChallenge{}
    }
    
    currentTime := uint64(time.Now().Unix())
    challenges := make([]*TracingChallenge, 0, len(s.Challenges))
    
    for hash, challenge := range s.Challenges {
        if challenge == nil {
            continue
        }
        
     
        if expiry, exists := s.ChallengeExpiry[hash]; exists {
            if currentTime > expiry {
                continue
            }
        }
        
        challenges = append(challenges, challenge)
    }
    
    return challenges
}

