package antispam

import (
	"math"
	"sync"
	"time"
)

type Decision int

const (
	Admit Decision = iota
	RejectRateLimited
	RejectGlobalFull
	RejectBreakerTripped
	RejectShareFull
	RejectUnknownShare
)

func (d Decision) String() string {
	switch d {
	case Admit:
		return "admit"
	case RejectRateLimited:
		return "reject_rate_limited"
	case RejectGlobalFull:
		return "reject_global_full"
	case RejectBreakerTripped:
		return "reject_breaker_tripped"
	case RejectShareFull:
		return "reject_share_full"
	case RejectUnknownShare:
		return "reject_unknown_share"
	default:
		return "unknown"
	}
}

type Config struct {
	RateBase        float64
	RateMax         float64
	RateStakeCoeff  float64
	BurstBase       float64
	BurstMax        float64
	BurstStakeCoeff float64

	GlobalRate  float64
	GlobalBurst float64

	MempoolHiWater int
	MempoolLoWater int

	TripMinStakeFraction float64

	MaxTrackedIdentities int

	Tiers        []Share
	Registration Share
	Withdrawal   Share
	Claims       Share
	Staking      Share
	Conflicts    Share
}

type Share struct {
	Rate     float64
	Burst    float64
	Reserved float64
}

func DefaultConfig() Config {
	return Config{
		RateBase:             1.0,
		RateMax:              50.0,
		RateStakeCoeff:       500.0,
		BurstBase:            10.0,
		BurstMax:             200.0,
		BurstStakeCoeff:      2000.0,
		GlobalRate:           1000.0,
		GlobalBurst:          4000.0,
		MempoolHiWater:       9000,
		MempoolLoWater:       6000,
		TripMinStakeFraction: 0.001,
		MaxTrackedIdentities: 100000,
		Tiers: []Share{
			{Rate: 400, Burst: 1600, Reserved: 1},
			{Rate: 300, Burst: 1200, Reserved: 0.25},
			{Rate: 200, Burst: 800, Reserved: 0.25},
		},
		Registration: Share{Rate: 20, Burst: 80, Reserved: 1},
		Withdrawal:   Share{Rate: 100, Burst: 400, Reserved: 1},
		Claims:       Share{Rate: 20, Burst: 80, Reserved: 1},
		Staking:      Share{Rate: 20, Burst: 80, Reserved: 1},
		Conflicts:    Share{Rate: 10, Burst: 40, Reserved: 1},
	}
}

func (cfg Config) normalized() Config {
	if cfg.MaxTrackedIdentities < 1 {
		cfg.MaxTrackedIdentities = 1
	}
	if cfg.MempoolLoWater > cfg.MempoolHiWater {
		cfg.MempoolLoWater = cfg.MempoolHiWater
	}
	cfg.RateBase = finiteNonNegative(cfg.RateBase)
	cfg.RateMax = finiteNonNegative(cfg.RateMax)
	cfg.RateStakeCoeff = finiteNonNegative(cfg.RateStakeCoeff)
	cfg.BurstBase = finiteNonNegative(cfg.BurstBase)
	cfg.BurstMax = finiteNonNegative(cfg.BurstMax)
	cfg.BurstStakeCoeff = finiteNonNegative(cfg.BurstStakeCoeff)
	cfg.GlobalRate = finiteNonNegative(cfg.GlobalRate)
	cfg.GlobalBurst = finiteNonNegative(cfg.GlobalBurst)
	cfg.TripMinStakeFraction = sanitizeFraction(cfg.TripMinStakeFraction)
	cfg.Tiers = append([]Share(nil), cfg.Tiers...)
	for i := range cfg.Tiers {
		cfg.Tiers[i] = cfg.Tiers[i].normalized()
	}
	cfg.Registration = cfg.Registration.normalized()
	cfg.Withdrawal = cfg.Withdrawal.normalized()
	cfg.Claims = cfg.Claims.normalized()
	cfg.Staking = cfg.Staking.normalized()
	cfg.Conflicts = cfg.Conflicts.normalized()
	return cfg
}

func (s Share) normalized() Share {
	return Share{Rate: finiteNonNegative(s.Rate), Burst: finiteNonNegative(s.Burst), Reserved: sanitizeFraction(s.Reserved)}
}

func finiteNonNegative(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 {
		return 0
	}
	return x
}

type Kind int

const (
	KindGeneral Kind = iota
	KindRegistration
	KindClaim
	KindStaking
)

type Request struct {
	IdentityID    string
	StakeFraction float64
	Known         bool
	Kind          Kind
}

type ShieldedRequest struct {
	Tier       int
	Withdrawal bool
}

type bucket struct {
	tokens   float64
	last     time.Time
	rate     float64
	capacity float64
}

func (b *bucket) refill(now time.Time, rate, capacity float64) {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	b.tokens += elapsed * rate
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	b.rate = rate
	b.capacity = capacity
}

type shareBucket struct {
	cfg Share
	b   bucket
}

func newShareBucket(cfg Share, now time.Time) shareBucket {
	return shareBucket{cfg: cfg, b: bucket{tokens: cfg.Burst, last: now}}
}

func (s *shareBucket) draw(now time.Time, tripped, consume bool) Decision {
	rate, capacity := s.cfg.Rate, s.cfg.Burst
	if tripped {
		rate *= s.cfg.Reserved
		capacity *= s.cfg.Reserved
	}
	s.b.refill(now, rate, capacity)
	switch {
	case s.b.tokens >= 1:
		if consume {
			s.b.tokens--
		}
		return Admit
	case tripped:
		return RejectBreakerTripped
	default:
		return RejectShareFull
	}
}

func (b *bucket) fullAt(now time.Time) bool {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	return b.tokens+elapsed*b.rate >= b.capacity
}

type Controller struct {
	cfg   Config
	clock func() time.Time

	mu                sync.Mutex
	identities        map[string]*bucket
	overflow          bucket
	unregistered      bucket
	global            bucket
	mempoolDepth      int
	tripped           bool
	registryAvailable bool

	tiers        []shareBucket
	registration shareBucket
	withdrawal   shareBucket
	claims       shareBucket
	staking      shareBucket
	conflicts    shareBucket
}

func NewController(cfg Config, clock func() time.Time) *Controller {
	if clock == nil {
		clock = time.Now
	}
	cfg = cfg.normalized()
	now := clock()
	tiers := make([]shareBucket, len(cfg.Tiers))
	for i, share := range cfg.Tiers {
		tiers[i] = newShareBucket(share, now)
	}
	return &Controller{
		cfg:               cfg,
		clock:             clock,
		identities:        make(map[string]*bucket),
		overflow:          bucket{tokens: cfg.BurstBase, last: now},
		unregistered:      bucket{tokens: cfg.BurstBase, last: now},
		global:            bucket{tokens: cfg.GlobalBurst, last: now},
		registryAvailable: true,
		tiers:             tiers,
		registration:      newShareBucket(cfg.Registration, now),
		withdrawal:        newShareBucket(cfg.Withdrawal, now),
		claims:            newShareBucket(cfg.Claims, now),
		staking:           newShareBucket(cfg.Staking, now),
		conflicts:         newShareBucket(cfg.Conflicts, now),
	}
}

func sanitizeFraction(x float64) float64 {
	if math.IsNaN(x) || x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

func clamp(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func (c *Controller) identityRate(stakeFraction float64, known bool) float64 {
	if !known || !c.registryAvailable {
		return c.cfg.RateBase
	}
	return clamp(c.cfg.RateBase+c.cfg.RateStakeCoeff*stakeFraction, c.cfg.RateBase, c.cfg.RateMax)
}

func (c *Controller) identityBurst(stakeFraction float64, known bool) float64 {
	if !known || !c.registryAvailable {
		return c.cfg.BurstBase
	}
	return clamp(c.cfg.BurstBase+c.cfg.BurstStakeCoeff*stakeFraction, c.cfg.BurstBase, c.cfg.BurstMax)
}

func (c *Controller) UpdateMempoolDepth(depth int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mempoolDepth = depth
	c.recomputeBreakerLocked()
}

func (c *Controller) SetRegistryAvailable(available bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.registryAvailable = available
	c.recomputeBreakerLocked()
}

func (c *Controller) recomputeBreakerLocked() {
	hi := c.cfg.MempoolHiWater
	lo := c.cfg.MempoolLoWater
	if !c.registryAvailable {
		hi = lo
	}
	if c.mempoolDepth >= hi {
		c.tripped = true
	} else if c.mempoolDepth <= lo {
		c.tripped = false
	}
}

func (c *Controller) Tripped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tripped
}

func (c *Controller) Admit(req Request) Decision {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	req.StakeFraction = sanitizeFraction(req.StakeFraction)

	share, ok := c.kindShareLocked(req.Kind)
	if !ok {
		return RejectUnknownShare
	}
	if c.tripped {
		authenticated := c.registryAvailable && req.Known
		if !authenticated || (share == nil && req.StakeFraction < c.cfg.TripMinStakeFraction) {
			return RejectBreakerTripped
		}
	}

	rate := c.identityRate(req.StakeFraction, req.Known)
	capacity := c.identityBurst(req.StakeFraction, req.Known)

	b, kind := c.resolveBucketLocked(req.IdentityID, req.Known, now, capacity)
	if kind == bucketShared {
		rate = c.cfg.RateBase
		capacity = c.cfg.BurstBase
	}

	b.refill(now, rate, capacity)
	if b.tokens < 1 {
		return RejectRateLimited
	}

	if share != nil {
		if d := share.draw(now, c.tripped, true); d != Admit {
			return d
		}
	} else {
		c.global.refill(now, c.cfg.GlobalRate, c.cfg.GlobalBurst)
		if c.global.tokens < 1 {
			return RejectGlobalFull
		}
		c.global.tokens -= 1
	}

	b.tokens -= 1
	if kind == bucketFresh {
		c.identities[req.IdentityID] = b
	}
	return Admit
}

func (c *Controller) kindShareLocked(k Kind) (*shareBucket, bool) {
	switch k {
	case KindGeneral:
		return nil, true
	case KindRegistration:
		return &c.registration, true
	case KindClaim:
		return &c.claims, true
	case KindStaking:
		return &c.staking, true
	default:
		return nil, false
	}
}

func (c *Controller) CheckShielded(req ShieldedRequest) Decision {
	return c.shielded(req, false)
}

func (c *Controller) TakeShielded(req ShieldedRequest) Decision {
	return c.shielded(req, true)
}

func (c *Controller) TakeConflict() Decision {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conflicts.draw(c.clock(), c.tripped, true)
}

func (c *Controller) shielded(req ShieldedRequest, consume bool) Decision {
	c.mu.Lock()
	defer c.mu.Unlock()
	share := &c.withdrawal
	if !req.Withdrawal {
		if req.Tier < 0 || req.Tier >= len(c.tiers) {
			return RejectUnknownShare
		}
		share = &c.tiers[req.Tier]
	}
	return share.draw(c.clock(), c.tripped, consume)
}

type bucketKind int

const (
	bucketExisting bucketKind = iota
	bucketFresh
	bucketShared
)

const evictionScanLimit = 64

func (c *Controller) resolveBucketLocked(id string, known bool, now time.Time, capacity float64) (*bucket, bucketKind) {
	if !known {
		return &c.unregistered, bucketShared
	}
	if b, ok := c.identities[id]; ok {
		return b, bucketExisting
	}
	if len(c.identities) >= c.cfg.MaxTrackedIdentities {
		c.evictFullBucketsLocked(now)
	}
	if len(c.identities) >= c.cfg.MaxTrackedIdentities {
		return &c.overflow, bucketShared
	}
	return &bucket{tokens: capacity, last: now}, bucketFresh
}

func (c *Controller) evictFullBucketsLocked(now time.Time) {
	scanned := 0
	for id, b := range c.identities {
		if scanned >= evictionScanLimit {
			return
		}
		scanned++
		if b.fullAt(now) {
			delete(c.identities, id)
		}
	}
}

func (c *Controller) TrackedIdentities() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.identities)
}
