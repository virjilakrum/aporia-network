package antispam

import (
	"math"
	"math/big"
	"math/rand"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aporia-zero/network/pkg/rln"
)

func shareConfig() Config {
	cfg := DefaultConfig()
	cfg.MempoolHiWater = 100
	cfg.MempoolLoWater = 50
	cfg.Tiers = []Share{
		{Rate: 2, Burst: 8, Reserved: 1},
		{Rate: 2, Burst: 8, Reserved: 0.25},
		{Rate: 2, Burst: 8, Reserved: 0},
	}
	cfg.Registration = Share{Rate: 1, Burst: 4, Reserved: 1}
	cfg.Withdrawal = Share{Rate: 1, Burst: 4, Reserved: 1}
	cfg.Claims = Share{Rate: 1, Burst: 4, Reserved: 1}
	cfg.Staking = Share{Rate: 1, Burst: 4, Reserved: 1}
	cfg.Conflicts = Share{Rate: 1, Burst: 4, Reserved: 0.5}
	return cfg
}

func takeN(c *Controller, req ShieldedRequest, n int) (admitted int, lastReject Decision) {
	for i := 0; i < n; i++ {
		if d := c.TakeShielded(req); d == Admit {
			admitted++
		} else {
			lastReject = d
		}
	}
	return admitted, lastReject
}

func fieldElement(t *testing.T, n int64) rln.Element {
	t.Helper()
	e, err := rln.ElementFromBig(big.NewInt(n))
	if err != nil {
		t.Fatalf("element %d: %v", n, err)
	}
	return e
}

func testRegistry(t *testing.T) *rln.Registry {
	t.Helper()
	r, err := rln.NewRegistry(rln.Config{EpochHeights: 10, BlockCap: 4, Quotas: []uint32{3, 3, 3}, MaxPending: 16, MaxBlocked: 64, BlacklistsPerBlock: 4}, 0)
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return r
}

func TestShieldedLaneSkipsPerAccountBucket(t *testing.T) {
	fields := reflect.VisibleFields(reflect.TypeOf(ShieldedRequest{}))
	if len(fields) != 2 || fields[0].Name != "Tier" || fields[1].Name != "Withdrawal" {
		t.Fatalf("a shielded request must carry no stable identifier, it has fields %v", fields)
	}

	clk := newFakeClock()
	cfg := shareConfig()
	c := NewController(cfg, clk.now)

	for tier, share := range cfg.Tiers {
		admitted, reject := takeN(c, ShieldedRequest{Tier: tier}, 20)
		if admitted != int(share.Burst) || reject != RejectShareFull {
			t.Fatalf("tier %d must be bounded by its share alone (burst %v), got %d admits, last %v", tier, share.Burst, admitted, reject)
		}
	}
	if admitted, _ := takeN(c, ShieldedRequest{Withdrawal: true}, 20); admitted != int(cfg.Withdrawal.Burst) {
		t.Fatalf("withdrawals must be bounded by their share (burst %v), got %d", cfg.Withdrawal.Burst, admitted)
	}

	if c.TrackedIdentities() != 0 {
		t.Fatalf("shielded admission must create no per account bucket, got %d tracked", c.TrackedIdentities())
	}
	if admitted, _ := admitN(c, Request{IdentityID: "fresh-key", Known: false}, 20); admitted != int(cfg.BurstBase) {
		t.Fatalf("shielded admission must not drain the shared unauthenticated bucket, got %d admits", admitted)
	}
}

func TestShieldedSharesAreIndependentOfOtherShares(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	cfg.GlobalBurst = 5
	cfg.GlobalRate = 0
	c := NewController(cfg, clk.now)

	for i := 0; i < 5; i++ {
		if d := c.Admit(Request{IdentityID: "acct" + strconv.Itoa(i), Known: true}); d != Admit {
			t.Fatalf("draining the transparent share: got %v", d)
		}
	}
	if d := c.Admit(Request{IdentityID: "late", Known: true}); d != RejectGlobalFull {
		t.Fatalf("the transparent share must be empty, got %v", d)
	}

	if admitted, _ := takeN(c, ShieldedRequest{Tier: 0}, 20); admitted != 8 {
		t.Fatalf("an empty transparent share must not starve the base tier, got %d", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 1}, 20); admitted != 8 {
		t.Fatalf("an exhausted tier must not starve another tier, got %d", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Withdrawal: true}, 20); admitted != 4 {
		t.Fatalf("withdrawals must keep their reserved share, got %d", admitted)
	}
	if admitted, _ := admitN(c, Request{IdentityID: "joiner", Known: true, Kind: KindRegistration}, 20); admitted != 4 {
		t.Fatalf("registrations must keep their reserved share, got %d", admitted)
	}
	if admitted, _ := admitN(c, Request{IdentityID: "validator", Known: true, Kind: KindStaking}, 20); admitted != 4 {
		t.Fatalf("staking must keep its reserved share, got %d", admitted)
	}
	if admitted, _ := admitN(c, Request{IdentityID: "claimant", Known: true, Kind: KindClaim}, 20); admitted != 4 {
		t.Fatalf("an exhausted staking share must not starve slashing claims, got %d", admitted)
	}
	if d := c.Admit(Request{IdentityID: "later", Known: true}); d != RejectGlobalFull {
		t.Fatalf("reserved shares must not refill the transparent share, got %v", d)
	}
}

func TestReservedSharesHoldUnderTrippedBreaker(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	c := NewController(cfg, clk.now)

	c.UpdateMempoolDepth(cfg.MempoolHiWater)
	if !c.Tripped() {
		t.Fatalf("breaker should trip at hi-water")
	}
	if d := c.Admit(Request{IdentityID: "low-stake", Known: true}); d != RejectBreakerTripped {
		t.Fatalf("a tripped breaker must still shed general transparent traffic outside the secured set, got %v", d)
	}

	if admitted, _ := takeN(c, ShieldedRequest{Tier: 0}, 20); admitted != 8 {
		t.Fatalf("the base tier must keep its whole reserved share, got %d", admitted)
	}
	if admitted, reject := takeN(c, ShieldedRequest{Tier: 1}, 20); admitted != 2 || reject != RejectBreakerTripped {
		t.Fatalf("tier 1 must be held to its reserved quarter (2 of 8), got %d, last %v", admitted, reject)
	}
	if admitted, reject := takeN(c, ShieldedRequest{Tier: 2}, 20); admitted != 0 || reject != RejectBreakerTripped {
		t.Fatalf("a tier without a reserved share must wait for the reset, got %d, last %v", admitted, reject)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Withdrawal: true}, 20); admitted != 4 {
		t.Fatalf("withdrawals must be served under a tripped breaker, got %d", admitted)
	}
	if admitted, _ := admitN(c, Request{IdentityID: "newcomer", Known: true, Kind: KindRegistration}, 20); admitted != 4 {
		t.Fatalf("registrations from outside the secured set must be served under a tripped breaker, got %d", admitted)
	}
	for _, kind := range []Kind{KindRegistration, KindClaim, KindStaking} {
		if d := c.Admit(Request{IdentityID: "fresh-key", Known: false, Kind: kind}); d != RejectBreakerTripped {
			t.Fatalf("a tripped breaker must still shed unauthenticated kind %d, got %v", kind, d)
		}
	}
	if admitted, _ := admitN(c, Request{IdentityID: "claimant", Known: true, Kind: KindClaim}, 20); admitted != 4 {
		t.Fatalf("claims must be served under a tripped breaker, got %d", admitted)
	}
	if admitted, _ := admitN(c, Request{IdentityID: "validator", Known: true, Kind: KindStaking}, 20); admitted != 4 {
		t.Fatalf("staking must be served under a tripped breaker from its own share, got %d", admitted)
	}

	clk.advance(2 * time.Second)
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 1}, 20); admitted != 1 {
		t.Fatalf("while tripped tier 1 refills at its reserved rate (0.5 per second), got %d in 2s", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 0}, 20); admitted != 4 {
		t.Fatalf("while tripped the base tier refills at its full rate, got %d in 2s", admitted)
	}

	c.UpdateMempoolDepth(cfg.MempoolLoWater)
	clk.advance(10 * time.Second)
	for tier := range cfg.Tiers {
		if admitted, _ := takeN(c, ShieldedRequest{Tier: tier}, 20); admitted != 8 {
			t.Fatalf("after the reset tier %d must regain its full share, got %d", tier, admitted)
		}
	}

	c.SetRegistryAvailable(false)
	c.UpdateMempoolDepth(cfg.MempoolLoWater)
	clk.advance(10 * time.Second)
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 2}, 20); admitted != 0 {
		t.Fatalf("with membership state unavailable the breaker trips at lo-water and holds tiers to their reserved shares, got %d", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 0}, 20); admitted != 8 {
		t.Fatalf("the base tier keeps its reserved share when membership state is unavailable, got %d", admitted)
	}
	if d := c.Admit(Request{IdentityID: "newcomer", Known: true, Kind: KindRegistration}); d != RejectBreakerTripped {
		t.Fatalf("with membership state unavailable a tripped breaker must refuse registrations, got %v", d)
	}
}

func TestReservedKindsStillDrawThePerAccountBucket(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	cfg.Registration = Share{Rate: 1, Burst: 50, Reserved: 1}
	c := NewController(cfg, clk.now)

	if admitted, reject := admitN(c, Request{IdentityID: "joiner", Known: true, Kind: KindRegistration}, 30); admitted != int(cfg.BurstBase) || reject != RejectRateLimited {
		t.Fatalf("one account must be held to its own bucket (burst %v) inside a larger share, got %d, last %v", cfg.BurstBase, admitted, reject)
	}
	if admitted, _ := admitN(c, Request{IdentityID: "other", Known: true, Kind: KindRegistration}, 30); admitted != int(cfg.BurstBase) {
		t.Fatalf("a second account must get its own bucket from the same share, got %d", admitted)
	}
	if c.TrackedIdentities() != 2 {
		t.Fatalf("both registering accounts must be tracked, got %d", c.TrackedIdentities())
	}
}

func TestReservedKindsAreHeldToTheirReservedFractionUnderTrip(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	cfg.Registration = Share{Rate: 1, Burst: 8, Reserved: 0.25}
	c := NewController(cfg, clk.now)
	c.UpdateMempoolDepth(cfg.MempoolHiWater)
	if admitted, reject := admitN(c, Request{IdentityID: "joiner", Known: true, Kind: KindRegistration}, 8); admitted != 2 || reject != RejectBreakerTripped {
		t.Fatalf("a tripped breaker must hold registrations to their reserved quarter (2 of 8), got %d, last %v", admitted, reject)
	}
}

func TestConflictVerificationHasItsOwnBudget(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	c := NewController(cfg, clk.now)

	takeN(c, ShieldedRequest{Tier: 1}, 20)
	conflicts := 0
	for i := 0; i < 20; i++ {
		if c.TakeConflict() == Admit {
			conflicts++
		}
	}
	if conflicts != 4 {
		t.Fatalf("conflict verification must have its own share (burst 4) untouched by an exhausted tier, got %d", conflicts)
	}
	if d := c.TakeConflict(); d != RejectShareFull {
		t.Fatalf("an empty conflict share must refuse further verification, got %v", d)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 0}, 20); admitted != 8 {
		t.Fatalf("an exhausted conflict share must not touch the tiers, got %d", admitted)
	}

	clk.advance(10 * time.Second)
	c.UpdateMempoolDepth(cfg.MempoolHiWater)
	conflicts = 0
	for i := 0; i < 20; i++ {
		if c.TakeConflict() == Admit {
			conflicts++
		}
	}
	if conflicts != 2 {
		t.Fatalf("a tripped breaker must hold conflict verification to its reserved half (2 of 4), got %d", conflicts)
	}
}

func TestShieldedGateConsumesNothing(t *testing.T) {
	clk := newFakeClock()
	c := NewController(shareConfig(), clk.now)
	for i := 0; i < 100; i++ {
		if d := c.CheckShielded(ShieldedRequest{Tier: 1}); d != Admit {
			t.Fatalf("gate %d: got %v", i, d)
		}
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 1}, 20); admitted != 8 {
		t.Fatalf("the gate must consume nothing, got %d tokens left", admitted)
	}
	if d := c.CheckShielded(ShieldedRequest{Tier: 1}); d != RejectShareFull {
		t.Fatalf("the gate must report an empty share with a retry signal, got %v", d)
	}
}

func TestUnknownSharesAreRejected(t *testing.T) {
	clk := newFakeClock()
	c := NewController(shareConfig(), clk.now)
	for _, tier := range []int{-1, 3, math.MaxInt} {
		if d := c.TakeShielded(ShieldedRequest{Tier: tier}); d != RejectUnknownShare {
			t.Fatalf("tier %d: got %v", tier, d)
		}
		if d := c.CheckShielded(ShieldedRequest{Tier: tier}); d != RejectUnknownShare {
			t.Fatalf("gate tier %d: got %v", tier, d)
		}
	}
	if d := c.Admit(Request{IdentityID: "x", Known: true, Kind: Kind(7)}); d != RejectUnknownShare || c.TrackedIdentities() != 0 {
		t.Fatalf("an unknown kind must be rejected before any bucket is created, got %v, %d tracked", d, c.TrackedIdentities())
	}

	cfg := shareConfig()
	cfg.Tiers = nil
	if d := NewController(cfg, clk.now).TakeShielded(ShieldedRequest{Tier: 0}); d != RejectUnknownShare {
		t.Fatalf("a controller without tiers must admit no shielded transfer, got %v", d)
	}
}

func TestShareConfigCannotFailOpen(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	cfg.Tiers = []Share{
		{Rate: math.NaN(), Burst: math.NaN(), Reserved: math.NaN()},
		{Rate: math.Inf(1), Burst: 3, Reserved: math.NaN()},
		{Rate: -5, Burst: -5, Reserved: -1},
		{Rate: 1, Burst: math.Inf(1), Reserved: 1},
		{Rate: 2, Burst: 4, Reserved: math.Inf(1)},
	}
	c := NewController(cfg, clk.now)
	if !math.IsNaN(cfg.Tiers[0].Rate) {
		t.Fatalf("normalizing must not rewrite the caller's tier slice, got %+v", cfg.Tiers[0])
	}
	cfg.Tiers[0] = Share{Rate: 100, Burst: 100, Reserved: 1}

	if admitted, _ := takeN(c, ShieldedRequest{Tier: 0}, 10); admitted != 0 {
		t.Fatalf("a NaN share must admit nothing, and later edits to the caller's slice must not reach the controller, got %d", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 2}, 10); admitted != 0 {
		t.Fatalf("a negative share must admit nothing, got %d", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 3}, 10); admitted != 0 {
		t.Fatalf("an infinite burst must be treated as zero, got %d", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 1}, 10); admitted != 3 {
		t.Fatalf("the finite burst of an infinite rate share must still be served, got %d", admitted)
	}
	clk.advance(time.Hour)
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 1}, 10); admitted != 0 {
		t.Fatalf("an infinite rate must be treated as zero, never as unlimited, got %d after an hour", admitted)
	}
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 3}, 10); admitted != 0 {
		t.Fatalf("an infinite burst must stay zero after refills, got %d", admitted)
	}

	c.UpdateMempoolDepth(cfg.MempoolHiWater)
	clk.advance(time.Hour)
	if admitted, _ := takeN(c, ShieldedRequest{Tier: 4}, 10); admitted != 4 {
		t.Fatalf("an infinite reserved fraction must be capped at the whole share under a tripped breaker, got %d", admitted)
	}
}

func TestRegistryCommitTakesOneTierTokenForRerandomizedCopies(t *testing.T) {
	clk := newFakeClock()
	c := NewController(shareConfig(), clk.now)
	reg := testRegistry(t)
	take := func() bool { return c.TakeShielded(ShieldedRequest{Tier: 1}) == Admit }

	signal := rln.Signal{Epoch: 0, Tier: 1, Nullifier: fieldElement(t, 7), X: fieldElement(t, 8), Y: fieldElement(t, 9)}
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			copyOf := signal
			copyOf.Tx[0], copyOf.Tx[1] = byte(i), 1
			if status, _ := reg.Commit(copyOf, take); status == rln.Admitted {
				admitted.Add(1)
			} else if status != rln.Rebroadcast {
				t.Errorf("copy %d: got %v", i, status)
			}
		}(i)
	}
	wg.Wait()

	if admitted.Load() != 1 {
		t.Fatalf("64 copies of one share must be admitted once, got %d", admitted.Load())
	}
	if left, _ := takeN(c, ShieldedRequest{Tier: 1}, 20); left != 7 {
		t.Fatalf("the copies must cost one tier token in total, %d of 8 left", left)
	}
}

func TestShareRejectionDoesNotBurnTheNullifier(t *testing.T) {
	clk := newFakeClock()
	cfg := shareConfig()
	c := NewController(cfg, clk.now)
	reg := testRegistry(t)
	takeTier := func(tier int) func() bool {
		return func() bool { return c.TakeShielded(ShieldedRequest{Tier: tier}) == Admit }
	}

	takeN(c, ShieldedRequest{Tier: 0}, 8)
	base := rln.Signal{Epoch: 0, Tier: 0, Nullifier: fieldElement(t, 11), X: fieldElement(t, 12), Y: fieldElement(t, 13), Tx: rln.TxHash{1}}
	if status, _ := reg.Commit(base, takeTier(0)); status != rln.Refused {
		t.Fatalf("an empty tier share must refuse the commit, got %v", status)
	}
	if status := reg.Peek(base); status != rln.Fresh {
		t.Fatalf("a refused commit must leave the nullifier unused, got %v", status)
	}
	clk.advance(time.Second)
	if status, _ := reg.Commit(base, takeTier(0)); status != rln.Admitted {
		t.Fatalf("the retry after the refill must be admitted, got %v", status)
	}

	c.UpdateMempoolDepth(cfg.MempoolHiWater)
	top := rln.Signal{Epoch: 0, Tier: 2, Nullifier: fieldElement(t, 21), X: fieldElement(t, 22), Y: fieldElement(t, 23), Tx: rln.TxHash{2}}
	if status, _ := reg.Commit(top, takeTier(2)); status != rln.Refused {
		t.Fatalf("a tripped breaker must refuse a tier without a reserved share, got %v", status)
	}
	c.UpdateMempoolDepth(cfg.MempoolLoWater)
	clk.advance(time.Second)
	if status, _ := reg.Commit(top, takeTier(2)); status != rln.Admitted {
		t.Fatalf("after the reset the same transaction must be admitted, got %v", status)
	}
}

func TestConcurrentShieldedAdmissionIsRaceFree(t *testing.T) {
	c := NewController(DefaultConfig(), nil)
	reg := testRegistry(t)
	elements := make([]rln.Element, 65)
	for i := range elements {
		elements[i] = fieldElement(t, int64(i))
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(g)))
			for i := 0; i < 300; i++ {
				req := ShieldedRequest{Tier: rng.Intn(4) - 1, Withdrawal: rng.Intn(5) == 0}
				switch rng.Intn(7) {
				case 0:
					c.CheckShielded(req)
				case 1:
					c.TakeShielded(req)
				case 2:
					c.Admit(Request{IdentityID: "id" + strconv.Itoa(rng.Intn(16)), StakeFraction: 0.01, Known: rng.Intn(4) != 0, Kind: Kind(rng.Intn(5))})
				case 3:
					c.UpdateMempoolDepth(rng.Intn(10000))
				case 4:
					c.SetRegistryAvailable(rng.Intn(2) == 0)
				case 5:
					c.TakeConflict()
				default:
					s := rln.Signal{Epoch: 0, Tier: rng.Intn(3), Nullifier: elements[rng.Intn(64)], X: elements[1+rng.Intn(64)], Tx: rln.TxHash{byte(g), byte(i), byte(i >> 8)}}
					reg.Commit(s, func() bool { return c.TakeShielded(ShieldedRequest{Tier: s.Tier}) == Admit })
					reg.Release(s.Tx)
				}
			}
		}(g)
	}
	wg.Wait()
	if c.TrackedIdentities() > 16 {
		t.Fatalf("expected at most 16 tracked identities, got %d", c.TrackedIdentities())
	}
}
