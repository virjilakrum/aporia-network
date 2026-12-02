package rln

import (
	"errors"
	"fmt"
	"sync"
)

const (
	inputsPerTransaction = 2
	MaxQuota             = 1024
)

type TxHash [32]byte

type Signal struct {
	Epoch     uint64
	Tier      int
	Nullifier Element
	X         Element
	Y         Element
	Tx        TxHash
	Spends    []Element
}

type Evidence struct {
	Epoch     uint64
	Tier      int
	Nullifier Element
	A0        Element
	Txs       [2]TxHash
}

type Status int

const (
	Fresh Status = iota
	Admitted
	Rebroadcast
	DoubleSignal
	Blocked
	SpendConflict
	StaleEpoch
	Malformed
	PendingFull
	Refused
)

func (s Status) String() string {
	switch s {
	case Fresh:
		return "fresh"
	case Admitted:
		return "admitted"
	case Rebroadcast:
		return "rebroadcast"
	case DoubleSignal:
		return "double_signal"
	case Blocked:
		return "blocked"
	case SpendConflict:
		return "spend_conflict"
	case StaleEpoch:
		return "stale_epoch"
	case Malformed:
		return "malformed"
	case PendingFull:
		return "pending_full"
	case Refused:
		return "refused"
	default:
		return "unknown"
	}
}

type Config struct {
	EpochHeights uint64
	BlockCap     int
	Quotas       []uint32
	MaxPending   int
	MaxBlocked   int
}

var (
	ErrConfig = errors.New("rln: invalid registry config")
	ErrBlock  = errors.New("rln: invalid committed block")
)

type key struct {
	epoch     uint64
	nullifier Element
}

type entry struct {
	tier   int
	x, y   Element
	tx     TxHash
	spends []Element
}

type Stats struct {
	Epoch     uint64
	Pending   int
	Committed int
	Blocked   int
}

type Registry struct {
	cfg Config

	mu         sync.Mutex
	nextHeight uint64
	epoch      uint64
	pending    map[key]entry
	byTx       map[TxHash]key
	spends     map[Element]TxHash
	committed  map[key]entry
	blocked    map[key]struct{}
}

func NewRegistry(cfg Config, nextHeight uint64) (*Registry, error) {
	if cfg.EpochHeights == 0 || cfg.BlockCap < 1 || cfg.MaxPending < 1 || len(cfg.Quotas) == 0 {
		return nil, ErrConfig
	}
	for _, quota := range cfg.Quotas {
		if quota == 0 || quota > MaxQuota || int64(cfg.MaxBlocked) < 3*int64(quota) {
			return nil, ErrConfig
		}
	}
	cfg.Quotas = append([]uint32(nil), cfg.Quotas...)
	return &Registry{
		cfg:        cfg,
		nextHeight: nextHeight,
		epoch:      nextHeight / cfg.EpochHeights,
		pending:    make(map[key]entry),
		byTx:       make(map[TxHash]key),
		spends:     make(map[Element]TxHash),
		committed:  make(map[key]entry),
		blocked:    make(map[key]struct{}),
	}, nil
}

func (r *Registry) Peek(s Signal) Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, _ := r.screenLocked(s)
	return status
}

func (r *Registry) Commit(s Signal, take func() bool) (Status, *Evidence) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, prior := r.screenLocked(s)
	switch {
	case status == DoubleSignal:
		return DoubleSignal, r.slashLocked(s, prior)
	case status != Fresh:
		return status, nil
	case len(r.pending) >= r.cfg.MaxPending:
		return PendingFull, nil
	case !take():
		return Refused, nil
	}
	r.recordLocked(s)
	return Admitted, nil
}

func (r *Registry) Recheck(tx TxHash) (bool, *Evidence) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.byTx[tx]
	if !ok {
		return false, nil
	}
	own := r.pending[k]
	if _, blocked := r.blocked[k]; blocked || !r.acceptedLocked(k.epoch) {
		r.releaseLocked(tx)
		return false, nil
	}
	prior, used := r.committed[k]
	if !used {
		return true, nil
	}
	var evidence *Evidence
	if prior.x != own.x {
		evidence = r.slashLocked(Signal{Epoch: k.epoch, Tier: own.tier, Nullifier: k.nullifier, X: own.x, Y: own.y, Tx: tx}, prior)
	}
	r.releaseLocked(tx)
	return false, evidence
}

func (r *Registry) Release(tx TxHash) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.releaseLocked(tx)
}

func (r *Registry) CommitBlock(height uint64, signals []Signal) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if height != r.nextHeight {
		return fmt.Errorf("%w: height %d, expected %d", ErrBlock, height, r.nextHeight)
	}
	if len(signals) > r.cfg.BlockCap {
		return fmt.Errorf("%w: %d shielded transactions, cap %d", ErrBlock, len(signals), r.cfg.BlockCap)
	}
	seen := make(map[key]struct{}, len(signals))
	for i, s := range signals {
		k := key{s.Epoch, s.Nullifier}
		_, repeated := seen[k]
		_, used := r.committed[k]
		if repeated || used || !r.wellFormed(s) || !r.acceptedLocked(s.Epoch) {
			return fmt.Errorf("%w: entry %d", ErrBlock, i)
		}
		seen[k] = struct{}{}
	}
	for _, s := range signals {
		r.committed[key{s.Epoch, s.Nullifier}] = entry{tier: s.Tier, x: s.X, y: s.Y, tx: s.Tx}
		r.releaseLocked(s.Tx)
	}
	r.nextHeight = height + 1
	if epoch := r.nextHeight / r.cfg.EpochHeights; epoch != r.epoch {
		r.epoch = epoch
		r.pruneLocked()
	}
	return nil
}

func (r *Registry) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Stats{Epoch: r.epoch, Pending: len(r.pending), Committed: len(r.committed), Blocked: len(r.blocked)}
}

func (r *Registry) wellFormed(s Signal) bool {
	if s.Tier < 0 || s.Tier >= len(r.cfg.Quotas) || s.X.IsZero() || len(s.Spends) > inputsPerTransaction {
		return false
	}
	for i := range s.Spends {
		for j := i + 1; j < len(s.Spends); j++ {
			if s.Spends[i] == s.Spends[j] {
				return false
			}
		}
	}
	return true
}

func (r *Registry) acceptedLocked(epoch uint64) bool {
	return epoch == r.epoch || (r.epoch > 0 && epoch == r.epoch-1)
}

func (r *Registry) screenLocked(s Signal) (Status, entry) {
	if !r.wellFormed(s) {
		return Malformed, entry{}
	}
	if !r.acceptedLocked(s.Epoch) {
		return StaleEpoch, entry{}
	}
	k := key{s.Epoch, s.Nullifier}
	if _, ok := r.blocked[k]; ok {
		return Blocked, entry{}
	}
	if prior, ok := r.committed[k]; ok {
		return rebroadcastOrDoubleSignal(prior, s), prior
	}
	if prior, ok := r.pending[k]; ok {
		return rebroadcastOrDoubleSignal(prior, s), prior
	}
	if _, ok := r.byTx[s.Tx]; ok {
		return Rebroadcast, entry{}
	}
	for _, nf := range s.Spends {
		if _, ok := r.spends[nf]; ok {
			return SpendConflict, entry{}
		}
	}
	return Fresh, entry{}
}

func rebroadcastOrDoubleSignal(prior entry, s Signal) Status {
	if prior.x == s.X {
		return Rebroadcast
	}
	return DoubleSignal
}

func (r *Registry) recordLocked(s Signal) {
	k := key{s.Epoch, s.Nullifier}
	spends := append([]Element(nil), s.Spends...)
	r.pending[k] = entry{tier: s.Tier, x: s.X, y: s.Y, tx: s.Tx, spends: spends}
	r.byTx[s.Tx] = k
	for _, nf := range spends {
		r.spends[nf] = s.Tx
	}
}

func (r *Registry) releaseLocked(tx TxHash) {
	k, ok := r.byTx[tx]
	if !ok {
		return
	}
	for _, nf := range r.pending[k].spends {
		if r.spends[nf] == tx {
			delete(r.spends, nf)
		}
	}
	delete(r.pending, k)
	delete(r.byTx, tx)
}

func (r *Registry) pruneLocked() {
	for k, e := range r.pending {
		if r.expired(k.epoch) {
			r.releaseLocked(e.tx)
		}
	}
	for k := range r.committed {
		if r.expired(k.epoch) {
			delete(r.committed, k)
		}
	}
	for k := range r.blocked {
		if r.expired(k.epoch) {
			delete(r.blocked, k)
		}
	}
}

func (r *Registry) expired(epoch uint64) bool {
	return epoch < r.epoch && !r.acceptedLocked(epoch)
}

func (r *Registry) slashLocked(s Signal, prior entry) *Evidence {
	secret, err := Recover(prior.x.Big(), prior.y.Big(), s.X.Big(), s.Y.Big())
	if err != nil {
		return nil
	}
	a0, err := ElementFromBig(secret)
	if err != nil {
		return nil
	}
	quota := r.cfg.Quotas[s.Tier]
	if !opens(a0, s.Epoch, s.Nullifier, quota) {
		return nil
	}
	r.blockLocked(key{s.Epoch, s.Nullifier})
	r.blacklistLocked(a0, quota)
	return &Evidence{Epoch: s.Epoch, Tier: s.Tier, Nullifier: s.Nullifier, A0: a0, Txs: [2]TxHash{prior.tx, s.Tx}}
}

func opens(a0 Element, epoch uint64, nullifier Element, quota uint32) bool {
	for j := uint32(0); j < quota; j++ {
		if Nullifier(A1(a0, epoch, j)) == nullifier {
			return true
		}
	}
	return false
}

func (r *Registry) blacklistLocked(a0 Element, quota uint32) {
	epochs := []uint64{r.epoch}
	if r.epoch > 0 {
		epochs = append(epochs, r.epoch-1)
	}
	epochs = append(epochs, r.epoch+1)
	for _, epoch := range epochs {
		for j := uint32(0); j < quota; j++ {
			if !r.blockLocked(key{epoch, Nullifier(A1(a0, epoch, j))}) {
				return
			}
		}
	}
}

func (r *Registry) blockLocked(k key) bool {
	if _, ok := r.blocked[k]; ok {
		return true
	}
	if len(r.blocked) >= r.cfg.MaxBlocked {
		return false
	}
	r.blocked[k] = struct{}{}
	return true
}
