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
	}
}

func (cfg Config) normalized() Config {
	if cfg.MaxTrackedIdentities < 1 {
		cfg.MaxTrackedIdentities = 1
	}
	if cfg.MempoolLoWater > cfg.MempoolHiWater {
		cfg.MempoolLoWater = cfg.MempoolHiWater
	}
	return cfg
}

type Request struct {
	IdentityID    string
	StakeFraction float64
	Known         bool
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
}

func NewController(cfg Config, clock func() time.Time) *Controller {
	if clock == nil {
		clock = time.Now
	}
	cfg = cfg.normalized()
	now := clock()
	return &Controller{
		cfg:               cfg,
		clock:             clock,
		identities:        make(map[string]*bucket),
		overflow:          bucket{tokens: cfg.BurstBase, last: now},
		unregistered:      bucket{tokens: cfg.BurstBase, last: now},
		global:            bucket{tokens: cfg.GlobalBurst, last: now},
		registryAvailable: true,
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

	if c.tripped {
		if !c.registryAvailable || !req.Known || req.StakeFraction < c.cfg.TripMinStakeFraction {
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

	c.global.refill(now, c.cfg.GlobalRate, c.cfg.GlobalBurst)
	if c.global.tokens < 1 {
		return RejectGlobalFull
	}

	b.tokens -= 1
	c.global.tokens -= 1
	if kind == bucketFresh {
		c.identities[req.IdentityID] = b
	}
	return Admit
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
