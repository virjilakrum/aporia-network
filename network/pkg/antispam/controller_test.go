package antispam

import (
	"math"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	t time.Time
}

func (f *fakeClock) now() time.Time { return f.t }

func (f *fakeClock) advance(d time.Duration) { f.t = f.t.Add(d) }

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(1700000000, 0)}
}

func admitN(c *Controller, req Request, n int) (admitted int, lastReject Decision) {
	for i := 0; i < n; i++ {
		d := c.Admit(req)
		if d == Admit {
			admitted++
		} else {
			lastReject = d
		}
	}
	return admitted, lastReject
}

func TestBaseFloorAdmitsZeroStakeIdentity(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	c := NewController(cfg, clk.now)

	req := Request{IdentityID: "honest", StakeFraction: 0, Known: true}

	admitted, reject := admitN(c, req, int(cfg.BurstBase)+5)
	if admitted != int(cfg.BurstBase) {
		t.Fatalf("expected %d burst admits, got %d", int(cfg.BurstBase), admitted)
	}
	if reject != RejectRateLimited {
		t.Fatalf("expected rate limited after burst, got %v", reject)
	}

	clk.advance(1 * time.Second)
	if d := c.Admit(req); d != Admit {
		t.Fatalf("expected base rate refill to admit after 1s, got %v", d)
	}
}

func TestWhaleCappedAtRateMaxAndBurstMax(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	c := NewController(cfg, clk.now)

	whale := Request{IdentityID: "whale", StakeFraction: 1.0, Known: true}

	admitted, reject := admitN(c, whale, int(cfg.BurstMax)+10)
	if admitted != int(cfg.BurstMax) {
		t.Fatalf("burst must be capped at BurstMax=%d, got %d admits", int(cfg.BurstMax), admitted)
	}
	if reject != RejectRateLimited {
		t.Fatalf("expected rate limited after burst cap, got %v", reject)
	}

	clk.advance(1 * time.Second)
	refillAdmits, _ := admitN(c, whale, int(cfg.RateMax)+10)
	if refillAdmits != int(cfg.RateMax) {
		t.Fatalf("sustained rate must be capped at RateMax=%d, got %d in one second", int(cfg.RateMax), refillAdmits)
	}
}

func TestGlobalBucketBoundsAggregate(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.GlobalBurst = 5
	cfg.GlobalRate = 1
	c := NewController(cfg, clk.now)

	admitted := 0
	var sawGlobalFull bool
	for i := 0; i < 20; i++ {
		req := Request{IdentityID: "id" + strconv.Itoa(i), StakeFraction: 0, Known: true}
		d := c.Admit(req)
		if d == Admit {
			admitted++
		}
		if d == RejectGlobalFull {
			sawGlobalFull = true
		}
	}
	if admitted != 5 {
		t.Fatalf("global burst of 5 must cap aggregate admits at 5 across identities, got %d", admitted)
	}
	if !sawGlobalFull {
		t.Fatalf("expected a RejectGlobalFull once global bucket drained")
	}
}

func TestCircuitBreakerTripsServesSecuredSetAndHysteresis(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.MempoolHiWater = 100
	cfg.MempoolLoWater = 50
	cfg.TripMinStakeFraction = 0.01
	c := NewController(cfg, clk.now)

	lowStake := Request{IdentityID: "low", StakeFraction: 0, Known: true}
	secured := Request{IdentityID: "secured", StakeFraction: 0.5, Known: true}
	unknown := Request{IdentityID: "ghost", StakeFraction: 0.9, Known: false}

	if d := c.Admit(lowStake); d != Admit {
		t.Fatalf("below hi-water low stake should admit, got %v", d)
	}

	c.UpdateMempoolDepth(100)
	if !c.Tripped() {
		t.Fatalf("breaker should trip at hi-water")
	}
	if d := c.Admit(lowStake); d != RejectBreakerTripped {
		t.Fatalf("tripped breaker must reject low stake, got %v", d)
	}
	if d := c.Admit(unknown); d != RejectBreakerTripped {
		t.Fatalf("tripped breaker must reject unknown identity even with high claimed stake, got %v", d)
	}
	if d := c.Admit(secured); d != Admit {
		t.Fatalf("tripped breaker must still serve secured set, got %v", d)
	}

	c.UpdateMempoolDepth(75)
	if !c.Tripped() {
		t.Fatalf("between lo and hi water the breaker must stay tripped (hysteresis)")
	}
	if d := c.Admit(lowStake); d != RejectBreakerTripped {
		t.Fatalf("still tripped in hysteresis band, got %v", d)
	}

	c.UpdateMempoolDepth(50)
	if c.Tripped() {
		t.Fatalf("breaker should reset at lo-water")
	}
	if d := c.Admit(lowStake); d != Admit {
		t.Fatalf("after reset low stake should admit again, got %v", d)
	}
}

func TestFailClosedWhenRegistryUnavailable(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.MempoolHiWater = 100
	cfg.MempoolLoWater = 50
	c := NewController(cfg, clk.now)

	whale := Request{IdentityID: "whale", StakeFraction: 1.0, Known: true}

	c.SetRegistryAvailable(false)

	admitted, reject := admitN(c, whale, int(cfg.BurstMax))
	if admitted != int(cfg.BurstBase) {
		t.Fatalf("registry down must collapse whale to base burst=%d, got %d", int(cfg.BurstBase), admitted)
	}
	if reject != RejectRateLimited {
		t.Fatalf("expected rate limited at base bucket, got %v", reject)
	}

	c.UpdateMempoolDepth(cfg.MempoolLoWater)
	if !c.Tripped() {
		t.Fatalf("registry down must tighten the breaker to trip at lo-water")
	}

	claimedSecured := Request{IdentityID: "claims-secured", StakeFraction: 1.0, Known: true}
	if d := c.Admit(claimedSecured); d != RejectBreakerTripped {
		t.Fatalf("registry down plus tripped must not honor a self-claimed secured identity, got %v", d)
	}
}

func TestRejectedProbesDoNotGrowIdentityMap(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.GlobalBurst = 3
	cfg.GlobalRate = 0
	cfg.MaxTrackedIdentities = 1000
	c := NewController(cfg, clk.now)

	admitted := 0
	for i := 0; i < 50; i++ {
		req := Request{IdentityID: "probe" + strconv.Itoa(i), StakeFraction: 0, Known: true}
		if c.Admit(req) == Admit {
			admitted++
		}
	}
	if admitted != 3 {
		t.Fatalf("global burst of 3 must cap admits at 3, got %d", admitted)
	}
	if c.TrackedIdentities() != 3 {
		t.Fatalf("only admitted identities may be tracked, globally rejected probes must not grow the map, got %d tracked", c.TrackedIdentities())
	}
}

func TestConcurrentAdmitIsRaceFree(t *testing.T) {
	c := NewController(DefaultConfig(), nil)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				c.Admit(Request{IdentityID: "id" + strconv.Itoa(i%16), StakeFraction: 0.01, Known: true})
				if i%50 == 0 {
					c.UpdateMempoolDepth(i)
				}
				if i%51 == 0 {
					c.SetRegistryAvailable(i%2 == 0)
				}
			}
		}()
	}
	wg.Wait()

	if c.TrackedIdentities() > 16 {
		t.Fatalf("expected at most 16 distinct identities tracked, got %d", c.TrackedIdentities())
	}
}

func TestOverflowBucketBoundsTrackedMemory(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.MaxTrackedIdentities = 2
	c := NewController(cfg, clk.now)

	admitN(c, Request{IdentityID: "a", StakeFraction: 0, Known: true}, 1)
	admitN(c, Request{IdentityID: "b", StakeFraction: 0, Known: true}, 1)

	overflowAdmits := 0
	for i := 0; i < int(cfg.BurstBase)+5; i++ {
		req := Request{IdentityID: "overflow" + strconv.Itoa(i), StakeFraction: 0, Known: true}
		if c.Admit(req) == Admit {
			overflowAdmits++
		}
	}
	if c.TrackedIdentities() != 2 {
		t.Fatalf("tracked identities must stay bounded at MaxTrackedIdentities=2, got %d", c.TrackedIdentities())
	}
	if overflowAdmits != int(cfg.BurstBase) {
		t.Fatalf("distinct new identities past the cap must share one bounded overflow bucket (burst=%d), got %d admits", int(cfg.BurstBase), overflowAdmits)
	}
}

func TestSustainedRateIsLinearInWindow(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	c := NewController(cfg, clk.now)

	req := Request{IdentityID: "steady", StakeFraction: 0, Known: true}

	admitN(c, req, int(cfg.BurstBase)+5)

	window := 5
	clk.advance(time.Duration(window) * time.Second)
	admitted, _ := admitN(c, req, int(cfg.RateBase)*window+10)
	expected := int(cfg.RateBase) * window
	if admitted != expected {
		t.Fatalf("sustained admits over %ds must equal RateBase*window=%d, got %d", window, expected, admitted)
	}
}

func TestMalformedStakeFractionCannotBypassLimits(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.MempoolHiWater = 100
	cfg.MempoolLoWater = 50
	cfg.TripMinStakeFraction = 0.01
	c := NewController(cfg, clk.now)

	nan := Request{IdentityID: "nan", StakeFraction: math.NaN(), Known: true}
	admitted, reject := admitN(c, nan, int(cfg.BurstBase)+5)
	if admitted != int(cfg.BurstBase) {
		t.Fatalf("NaN stake must collapse to base burst=%d, got %d admits", int(cfg.BurstBase), admitted)
	}
	if reject != RejectRateLimited {
		t.Fatalf("NaN stake must still hit the base rate limit, got %v", reject)
	}

	neg := Request{IdentityID: "neg", StakeFraction: -5, Known: true}
	negAdmitted, _ := admitN(c, neg, int(cfg.BurstBase)+5)
	if negAdmitted != int(cfg.BurstBase) {
		t.Fatalf("negative stake must collapse to base burst=%d, got %d admits", int(cfg.BurstBase), negAdmitted)
	}

	c.UpdateMempoolDepth(100)
	if d := c.Admit(Request{IdentityID: "nan2", StakeFraction: math.NaN(), Known: true}); d != RejectBreakerTripped {
		t.Fatalf("NaN stake must not bypass the tripped breaker, got %v", d)
	}
}

func TestUnregisteredIdentitiesShareOneBucket(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	c := NewController(cfg, clk.now)

	admitted := 0
	for i := 0; i < 50; i++ {
		req := Request{IdentityID: "fresh-key-" + strconv.Itoa(i), StakeFraction: 0, Known: false}
		if c.Admit(req) == Admit {
			admitted++
		}
	}
	if admitted != int(cfg.BurstBase) {
		t.Fatalf("unregistered keys must share one base bucket (burst=%d), got %d admits from 50 fresh keys", int(cfg.BurstBase), admitted)
	}
	if c.TrackedIdentities() != 0 {
		t.Fatalf("unregistered keys must not be tracked individually, got %d tracked", c.TrackedIdentities())
	}
}

func TestFullBucketsAreEvictedSoTrackingCannotBeCaptured(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	cfg.MaxTrackedIdentities = 50
	c := NewController(cfg, clk.now)

	for i := 0; i < cfg.MaxTrackedIdentities; i++ {
		admitN(c, Request{IdentityID: "sybil" + strconv.Itoa(i), StakeFraction: 0, Known: true}, 1)
	}
	if c.TrackedIdentities() != cfg.MaxTrackedIdentities {
		t.Fatalf("expected the tracked set to be full, got %d", c.TrackedIdentities())
	}

	clk.advance(2 * time.Second)

	staked := Request{IdentityID: "newcomer", StakeFraction: 1.0, Known: true}
	admitted, _ := admitN(c, staked, int(cfg.BurstMax)+10)
	if admitted != int(cfg.BurstMax) {
		t.Fatalf("idle sybil buckets that refilled must be evicted so a staked newcomer gets its own bucket (burst=%d), got %d admits", int(cfg.BurstMax), admitted)
	}
	if c.TrackedIdentities() > cfg.MaxTrackedIdentities {
		t.Fatalf("tracked identities must stay bounded at %d, got %d", cfg.MaxTrackedIdentities, c.TrackedIdentities())
	}
}

func TestClockBackwardDoesNotMintTokens(t *testing.T) {
	clk := newFakeClock()
	cfg := DefaultConfig()
	c := NewController(cfg, clk.now)

	req := Request{IdentityID: "id", StakeFraction: 0, Known: true}
	admitN(c, req, int(cfg.BurstBase)+5)

	clk.t = clk.t.Add(-10 * time.Second)
	if d := c.Admit(req); d != RejectRateLimited {
		t.Fatalf("a backward clock must not refill tokens, got %v", d)
	}
}

func probeAdmits(cfg Config) int {
	clk := newFakeClock()
	c := NewController(cfg, clk.now)
	admitted := 0
	for step := 0; step < 20; step++ {
		if step == 10 {
			c.UpdateMempoolDepth(cfg.MempoolHiWater)
		}
		for k, kind := range []Kind{KindGeneral, KindRegistration} {
			account := strconv.Itoa(k)
			reqs := []Request{
				{IdentityID: "a" + account, StakeFraction: 0, Known: true, Kind: kind},
				{IdentityID: "b" + account, StakeFraction: 0.5, Known: true, Kind: kind},
				{IdentityID: "c" + account, StakeFraction: 1, Known: true, Kind: kind},
				{IdentityID: "anon", Kind: kind},
			}
			for _, req := range reqs {
				n, _ := admitN(c, req, 10)
				admitted += n
			}
		}
		clk.advance(time.Second)
	}
	return admitted
}

func TestGeneralConfigCannotFailOpen(t *testing.T) {
	fields := []string{"RateBase", "RateMax", "RateStakeCoeff", "BurstBase", "BurstMax", "BurstStakeCoeff", "GlobalRate", "GlobalBurst", "TripMinStakeFraction"}
	with := func(names []string, v float64) Config {
		cfg := DefaultConfig()
		cfg.GlobalRate, cfg.GlobalBurst = 1, 5
		cfg.Registration = Share{Rate: 1000, Burst: 1000, Reserved: 1}
		for _, name := range names {
			reflect.ValueOf(&cfg).Elem().FieldByName(name).SetFloat(v)
		}
		return cfg
	}
	if probeAdmits(with(nil, 0)) == 0 {
		t.Fatalf("the probe must admit requests under a valid config")
	}
	groups := [][]string{fields}
	for _, name := range fields {
		groups = append(groups, []string{name})
	}
	for _, names := range groups {
		limit := probeAdmits(with(names, 0))
		for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -1} {
			if got := probeAdmits(with(names, bad)); got > limit {
				t.Fatalf("%v set to %v must admit nothing beyond the same fields at zero (%d), got %d", names, bad, limit, got)
			}
		}
	}
}
