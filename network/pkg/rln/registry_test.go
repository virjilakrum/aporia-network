package rln

import (
	"encoding/binary"
	"errors"
	"math"
	"math/rand"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

func testConfig() Config {
	return Config{EpochHeights: 10, BlockCap: 4, Quotas: []uint32{3, 5}, MaxPending: 64, MaxBlocked: 64, BlacklistsPerBlock: 4}
}

func newTestRegistry(t *testing.T, cfg Config, nextHeight uint64) *Registry {
	t.Helper()
	r, err := NewRegistry(cfg, nextHeight)
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return r
}

type member struct{ a0 Element }

func newMember(rng *rand.Rand) member { return member{a0: randomNonZero(rng)} }

func (m member) signal(epoch uint64, tier int, j uint32, x Element, tx uint64) Signal {
	a1 := A1(m.a0, epoch, j)
	return Signal{Epoch: epoch, Tier: tier, Nullifier: Nullifier(a1), X: x, Y: shareY(m.a0, a1, x), Tx: txHash(tx)}
}

func txHash(n uint64) TxHash {
	var h TxHash
	binary.BigEndian.PutUint64(h[:8], n)
	return h
}

type budget struct{ taken atomic.Int64 }

func (b *budget) take() bool {
	b.taken.Add(1)
	return true
}

func refuse() bool { return false }

func commitEmpty(t *testing.T, r *Registry, from, to uint64, recheck ...TxHash) {
	t.Helper()
	for h := from; h < to; h++ {
		if _, err := r.CommitBlock(h, nil); err != nil {
			t.Fatalf("empty block %d: %v", h, err)
		}
		for _, tx := range recheck {
			r.Recheck(tx)
		}
	}
}

func TestPeekRecordsNothing(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	s := newMember(rand.New(rand.NewSource(1))).signal(0, 0, 0, small(7), 1)
	for i := 0; i < 3; i++ {
		if got := r.Peek(s); got != Fresh {
			t.Fatalf("peek %d: got %v, want fresh", i, got)
		}
	}
	if got := r.Stats(); got.Pending != 0 || got.Committed != 0 || got.Blocked != 0 {
		t.Fatalf("peek must record nothing, got %+v", got)
	}
}

func TestRebroadcastIsDroppedAndDoubleSignalIsSlashed(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	m := newMember(rand.New(rand.NewSource(2)))
	var b budget

	first := m.signal(0, 1, 2, small(11), 1)
	if got, ev := r.Commit(first, b.take); got != Admitted || ev != nil {
		t.Fatalf("first commit: got %v, %v", got, ev)
	}

	rerandomized := first
	rerandomized.Tx = txHash(2)
	if got := r.Peek(rerandomized); got != Rebroadcast {
		t.Fatalf("same share under new bytes must peek as a rebroadcast, got %v", got)
	}
	if got, ev := r.Commit(rerandomized, b.take); got != Rebroadcast || ev != nil {
		t.Fatalf("a rebroadcast must be dropped without evidence, got %v, %v", got, ev)
	}

	second := m.signal(0, 1, 2, small(12), 3)
	if got := r.Peek(second); got != DoubleSignal {
		t.Fatalf("same nullifier with a different x must peek as a double signal, got %v", got)
	}
	got, ev := r.Commit(second, b.take)
	if got != DoubleSignal || ev == nil {
		t.Fatalf("a verified double signal must yield evidence, got %v, %v", got, ev)
	}
	if ev.A0 != m.a0 || ev.Nullifier != first.Nullifier || ev.Epoch != 0 || ev.Tier != 1 || ev.Txs != [2]TxHash{first.Tx, second.Tx} {
		t.Fatalf("evidence must name the recovered secret and both transactions, got %+v", ev)
	}
	if b.taken.Load() != 1 {
		t.Fatalf("only the first admission may consume a token, took %d", b.taken.Load())
	}

	if got := r.Peek(m.signal(0, 1, 2, small(13), 4)); got != Blocked {
		t.Fatalf("further copies of the slashed nullifier must be blocked, got %v", got)
	}
	if got := r.Peek(m.signal(0, 1, 0, small(14), 5)); got != Blocked {
		t.Fatalf("the slashed member's other message indices must be blacklisted, got %v", got)
	}
	if r.Recheck(first.Tx) {
		t.Fatalf("recheck must evict the slashed member's pending transaction")
	}
	if r.Stats().Pending != 0 {
		t.Fatalf("the evicted entry must be released, got %+v", r.Stats())
	}
}

func TestCapacityRejectionDoesNotBurnTheNullifier(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	r := newTestRegistry(t, testConfig(), 0)
	s := newMember(rng).signal(0, 0, 1, small(21), 1)

	if got, _ := r.Commit(s, refuse); got != Refused {
		t.Fatalf("a refused token must refuse the commit, got %v", got)
	}
	if r.Stats().Pending != 0 || r.Peek(s) != Fresh {
		t.Fatalf("a refused commit must record nothing, got %+v, %v", r.Stats(), r.Peek(s))
	}
	var b budget
	if got, _ := r.Commit(s, b.take); got != Admitted || b.taken.Load() != 1 {
		t.Fatalf("the retry must be admitted with one token, got %v, %d", got, b.taken.Load())
	}

	cfg := testConfig()
	cfg.MaxPending = 2
	full := newTestRegistry(t, cfg, 0)
	var fb budget
	signals := []Signal{newMember(rng).signal(0, 0, 0, small(1), 10), newMember(rng).signal(0, 0, 0, small(1), 11), newMember(rng).signal(0, 0, 0, small(1), 12)}
	for _, s := range signals[:2] {
		if got, _ := full.Commit(s, fb.take); got != Admitted {
			t.Fatalf("filling the pending set: got %v", got)
		}
	}
	if got := full.Peek(signals[2]); got != PendingFull {
		t.Fatalf("a full pending set must show at peek, before verification, got %v", got)
	}
	if got, _ := full.Commit(signals[2], fb.take); got != PendingFull || fb.taken.Load() != 2 {
		t.Fatalf("a full pending set must refuse before any token is taken, got %v, %d taken", got, fb.taken.Load())
	}
	full.Release(signals[0].Tx)
	if got, _ := full.Commit(signals[2], fb.take); got != Admitted {
		t.Fatalf("after a release the retry must be admitted, got %v", got)
	}
}

func TestRerandomizedCopiesCostOneToken(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	s := newMember(rand.New(rand.NewSource(4))).signal(0, 0, 2, small(31), 1)
	var b budget
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			copyOf := s
			copyOf.Tx = txHash(uint64(100 + i))
			switch got, _ := r.Commit(copyOf, b.take); got {
			case Admitted:
				admitted.Add(1)
			case Rebroadcast:
			default:
				t.Errorf("copy %d: got %v", i, got)
			}
		}(i)
	}
	wg.Wait()
	if admitted.Load() != 1 || b.taken.Load() != 1 {
		t.Fatalf("64 concurrent copies must admit one and take one token, got %d admitted, %d taken", admitted.Load(), b.taken.Load())
	}
}

func TestRecheckKeepsItsOwnEntryAndActsOnCommittedState(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	r := newTestRegistry(t, testConfig(), 0)
	alice, bob := newMember(rng), newMember(rng)
	var b budget

	a := alice.signal(0, 0, 0, small(41), 1)
	bb := bob.signal(0, 0, 1, small(42), 2)
	for _, s := range []Signal{a, bb} {
		if got, _ := r.Commit(s, b.take); got != Admitted {
			t.Fatalf("commit: got %v", got)
		}
	}
	for i := 0; i < 3; i++ {
		if !r.Recheck(a.Tx) {
			t.Fatalf("recheck %d must not mistake the transaction's own entry for a duplicate", i)
		}
	}

	rerandomized := a
	rerandomized.Tx = txHash(3)
	conflicting := bob.signal(0, 0, 1, small(43), 4)
	evidence, err := r.CommitBlock(0, []Signal{rerandomized, conflicting})
	if err != nil {
		t.Fatalf("commit block: %v", err)
	}
	if len(evidence) != 1 || evidence[0].A0 != bob.a0 || evidence[0].Txs != [2]TxHash{conflicting.Tx, bb.Tx} {
		t.Fatalf("a committed different x must yield evidence when the block commits, got %+v", evidence)
	}
	if r.Recheck(a.Tx) {
		t.Fatalf("a pending copy of a committed share must be evicted")
	}
	if r.Recheck(bb.Tx) {
		t.Fatalf("the losing side of a committed double signal must be evicted")
	}
	if got := r.Peek(bob.signal(0, 0, 2, small(44), 5)); got != Blocked {
		t.Fatalf("the evidence must blacklist the member, got %v", got)
	}
	if r.Recheck(txHash(99)) {
		t.Fatalf("an unknown transaction must not be kept")
	}
	if got := r.Stats(); got.Pending != 0 || b.taken.Load() != 2 {
		t.Fatalf("recheck must release evicted entries and take no tokens, got %+v, %d taken", got, b.taken.Load())
	}
}

func TestPreviousEpochDoubleSignalInAnEpochsLastBlockIsEvidenced(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 10)
	m := newMember(rand.New(rand.NewSource(15)))
	var b budget
	pending := m.signal(0, 0, 2, small(1), 1)
	if got, _ := r.Commit(pending, b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	commitEmpty(t, r, 10, 19, pending.Tx)
	conflicting := m.signal(0, 0, 2, small(2), 2)
	evidence, err := r.CommitBlock(19, []Signal{conflicting})
	if err != nil {
		t.Fatalf("last block of the epoch: %v", err)
	}
	if len(evidence) != 1 || evidence[0].A0 != m.a0 {
		t.Fatalf("the double signal must be evidenced before the epoch boundary prunes its tag, got %+v", evidence)
	}
	if got := r.Stats(); got.Epoch != 2 || got.Pending != 0 || got.Slashed != 1 {
		t.Fatalf("after the boundary the tag is pruned and the member stays slashed, got %+v", got)
	}
}

func TestBlacklistCoversPreviousCurrentAndNextEpoch(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 20)
	m := newMember(rand.New(rand.NewSource(6)))
	var b budget

	if got, _ := r.Commit(m.signal(1, 1, 4, small(51), 1), b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	if got, ev := r.Commit(m.signal(1, 1, 4, small(52), 2), b.take); got != DoubleSignal || ev == nil || ev.A0 != m.a0 {
		t.Fatalf("double signal: got %v, %+v", got, ev)
	}
	if got := r.Stats().Blocked; got != 3*5 {
		t.Fatalf("the blacklist must hold 3 * k_t entries, got %d", got)
	}

	blockedAt := func(epoch uint64) {
		t.Helper()
		for j := uint32(0); j < 5; j++ {
			if got := r.Peek(m.signal(epoch, 1, j, small(60+uint64(j)), 70)); got != Blocked {
				t.Fatalf("epoch %d index %d: got %v, want blocked", epoch, j, got)
			}
		}
	}
	blockedAt(1)
	blockedAt(2)

	commitEmpty(t, r, 20, 30)
	blockedAt(2)
	blockedAt(3)

	commitEmpty(t, r, 30, 40)
	blockedAt(3)
	if got := r.Peek(m.signal(4, 1, 0, small(80), 81)); got != Fresh {
		t.Fatalf("epoch e + 2 is outside the blacklist, got %v", got)
	}

	commitEmpty(t, r, 40, 50)
	if got := r.Stats(); got.Blocked != 0 || got.Bad != 0 || got.Slashed != 0 {
		t.Fatalf("blacklist entries, bad marks and the slashed record must be dropped with their epoch, got %+v", got)
	}
}

func TestCommittedNullifiersStayWithinTwoEpochs(t *testing.T) {
	cfg := Config{EpochHeights: 3, BlockCap: 4, Quotas: []uint32{8}, MaxPending: 8, MaxBlocked: 24, BlacklistsPerBlock: 4}
	r := newTestRegistry(t, cfg, 0)
	rng := rand.New(rand.NewSource(7))
	bound := 2 * cfg.BlockCap * int(cfg.EpochHeights)

	peak := 0
	for h := uint64(0); h < 30; h++ {
		tag := h / cfg.EpochHeights
		if tag > 0 {
			tag--
		}
		block := make([]Signal, cfg.BlockCap)
		for i := range block {
			block[i] = newMember(rng).signal(tag, 0, 0, small(1), h*10+uint64(i))
		}
		if _, err := r.CommitBlock(h, block); err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		n := r.Stats().Committed
		if n > bound {
			t.Fatalf("height %d: %d committed entries exceed 2 * C_block * H_e = %d", h, n, bound)
		}
		if n > peak {
			peak = n
		}
	}
	if peak <= bound/2 {
		t.Fatalf("the schedule must hold two epochs of tags at once, peak %d", peak)
	}
	if got := r.Peek(newMember(rng).signal(0, 0, 0, small(1), 999)); got != StaleEpoch {
		t.Fatalf("tags older than the previous epoch must be rejected, got %v", got)
	}
}

func TestCommitBlockRejectsInvalidBlocksWithoutSideEffects(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 20)
	m := newMember(rand.New(rand.NewSource(8)))
	used := m.signal(2, 0, 0, small(1), 1)
	if _, err := r.CommitBlock(20, []Signal{used}); err != nil {
		t.Fatalf("valid block: %v", err)
	}
	before := r.Stats()

	zeroX := m.signal(2, 0, 1, small(1), 2)
	zeroX.X = Element{}
	threeSpends := m.signal(2, 0, 1, small(1), 3)
	threeSpends.Spends = []Element{small(1), small(2), small(3)}
	cases := []struct {
		name    string
		height  uint64
		signals []Signal
	}{
		{"skipped height", 22, nil},
		{"replayed height", 20, nil},
		{"over the block cap", 21, []Signal{m.signal(2, 0, 1, small(1), 4), m.signal(2, 0, 2, small(1), 5), m.signal(2, 1, 3, small(1), 6), m.signal(2, 1, 4, small(1), 7), m.signal(1, 0, 0, small(1), 8)}},
		{"nullifier twice in one block", 21, []Signal{m.signal(2, 0, 1, small(1), 9), m.signal(2, 0, 1, small(2), 10)}},
		{"nullifier already committed", 21, []Signal{m.signal(2, 0, 0, small(1), 11)}},
		{"tag older than the previous epoch", 21, []Signal{m.signal(0, 0, 1, small(1), 12)}},
		{"tag from a future epoch", 21, []Signal{m.signal(3, 0, 1, small(1), 13)}},
		{"zero x", 21, []Signal{zeroX}},
		{"unknown tier", 21, []Signal{m.signal(2, 2, 1, small(1), 14)}},
		{"more inputs than the fixed shape", 21, []Signal{threeSpends}},
	}
	for _, tc := range cases {
		if evidence, err := r.CommitBlock(tc.height, tc.signals); !errors.Is(err, ErrBlock) || evidence != nil {
			t.Fatalf("%s: got %v, %v, want ErrBlock", tc.name, evidence, err)
		}
		if got := r.Stats(); got != before {
			t.Fatalf("%s: a rejected block must change nothing, got %+v, want %+v", tc.name, got, before)
		}
	}
	if _, err := r.CommitBlock(21, nil); err != nil {
		t.Fatalf("rejected blocks must not advance the height, the next height still commits: %v", err)
	}
}

func fullBlacklistConfig() Config {
	return Config{EpochHeights: 10, BlockCap: 4, Quotas: []uint32{4}, MaxPending: 16, MaxBlocked: 12, BlacklistsPerBlock: 4}
}

func TestSlashedMembersStayBlockedWhenTheBlacklistIsFull(t *testing.T) {
	cfg := fullBlacklistConfig()
	r := newTestRegistry(t, cfg, 20)
	rng := rand.New(rand.NewSource(9))
	members := []member{newMember(rng), newMember(rng), newMember(rng)}
	var b budget

	for i, m := range members {
		tx := uint64(10 * i)
		if got, _ := r.Commit(m.signal(1, 0, 0, small(1), tx), b.take); got != Admitted {
			t.Fatalf("member %d commit: got %v", i, got)
		}
		got, ev := r.Commit(m.signal(1, 0, 0, small(2), tx+1), b.take)
		if got != DoubleSignal || ev == nil || ev.A0 != m.a0 {
			t.Fatalf("member %d: evidence must not depend on blacklist room, got %v, %+v", i, got, ev)
		}
	}
	if got := r.Stats(); got.Blocked != cfg.MaxBlocked || got.Bad != 3 || got.Slashed != 3 || got.Overflows != 2 {
		t.Fatalf("every slashed member must be recorded and marked bad, and each blacklist that cannot fit counted, got %+v", got)
	}

	last := members[2]
	for i := 0; i < 20; i++ {
		replay := last.signal(1, 0, 0, small(2), 21)
		if got := r.Peek(replay); got != Blocked {
			t.Fatalf("replay %d of a recorded double signal must stop at peek, got %v", i, got)
		}
		if got, ev := r.Commit(replay, b.take); got != Blocked || ev != nil {
			t.Fatalf("replay %d must yield no second evidence, got %v, %+v", i, got, ev)
		}
	}

	second := members[1]
	if got, _ := r.Commit(second.signal(1, 0, 1, small(1), 30), b.take); got != Admitted {
		t.Fatalf("an unlisted key of a slashed member is admitted once, got %v", got)
	}
	if got := r.Peek(second.signal(1, 0, 1, small(5), 31)); got != Blocked {
		t.Fatalf("a conflict on any key of a recorded member must be blocked before verification, got %v", got)
	}
	evidence, err := r.CommitBlock(20, []Signal{second.signal(1, 0, 1, small(3), 32)})
	if err != nil || len(evidence) != 0 {
		t.Fatalf("a committed conflict for a recorded member must yield no second evidence, got %+v, %v", evidence, err)
	}
	if got := r.Stats(); got.Slashed != 3 || got.Bad != 3 || got.Overflows != 2 || got.Pending != 3 {
		t.Fatalf("replays and recorded conflicts must record nothing more, got %+v", got)
	}

	commitEmpty(t, r, 21, 40)
	if got, _ := r.Commit(last.signal(3, 0, 3, small(1), 40), b.take); got != Admitted {
		t.Fatalf("an unlisted tag e + 1 key is admitted once, got %v", got)
	}
	if got := r.Peek(last.signal(3, 0, 3, small(6), 41)); got != Blocked {
		t.Fatalf("a previous epoch detection must keep the record until tag e + 1 expires, got %v at epoch e + 2", got)
	}
	commitEmpty(t, r, 40, 50)
	if got := r.Stats(); got.Slashed != 0 || got.Blocked != 0 || got.Bad != 0 {
		t.Fatalf("the record, the bad marks and the blacklist must be dropped once tag e + 1 expires, got %+v", got)
	}
}

func TestBadMarkSurvivesReleaseWithAFullBlacklist(t *testing.T) {
	r := newTestRegistry(t, fullBlacklistConfig(), 10)
	rng := rand.New(rand.NewSource(17))
	filler, m := newMember(rng), newMember(rng)
	var b budget
	r.Commit(filler.signal(1, 0, 0, small(1), 1), b.take)
	if _, ev := r.Commit(filler.signal(1, 0, 0, small(2), 2), b.take); ev == nil {
		t.Fatalf("the filler must be slashed")
	}

	first, second := m.signal(1, 0, 2, small(1), 3), m.signal(1, 0, 2, small(2), 4)
	if got, _ := r.Commit(first, b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	if got, ev := r.Commit(second, b.take); got != DoubleSignal || ev == nil || r.Stats().Overflows != 1 {
		t.Fatalf("the double signal must be evidenced with a full blacklist, got %v, %+v, %+v", got, ev, r.Stats())
	}
	if r.Recheck(first.Tx) {
		t.Fatalf("recheck must evict the pending share of a member marked bad, even with a full blacklist")
	}
	taken := b.taken.Load()
	for _, s := range []Signal{first, second} {
		if got := r.Peek(s); got != Blocked {
			t.Fatalf("after its first share is released the bad key must stay blocked, got %v", got)
		}
		if got, _ := r.Commit(s, b.take); got != Blocked || b.taken.Load() != taken {
			t.Fatalf("a share on the bad key must not be admitted again, got %v with %d tokens", got, b.taken.Load()-taken)
		}
	}
}

func TestBlacklistWithPartialRoomFillsTheCurrentEpochFirst(t *testing.T) {
	cfg := fullBlacklistConfig()
	cfg.MaxBlocked = 12 + 5
	r := newTestRegistry(t, cfg, 20)
	rng := rand.New(rand.NewSource(18))
	filler, m := newMember(rng), newMember(rng)
	var b budget
	for i, member := range []member{filler, m} {
		tx := uint64(10 * i)
		r.Commit(member.signal(2, 0, 0, small(1), tx), b.take)
		if _, ev := r.Commit(member.signal(2, 0, 0, small(2), tx+1), b.take); ev == nil {
			t.Fatalf("member %d must be slashed", i)
		}
	}
	if got := r.Stats(); got.Blocked != cfg.MaxBlocked || got.Overflows != 1 {
		t.Fatalf("a blacklist that fits only in part must fill the room and count the rest, got %+v", got)
	}
	for j := uint32(1); j < 4; j++ {
		if got := r.Peek(m.signal(2, 0, j, small(9), 50)); got != Blocked {
			t.Fatalf("the current epoch row goes first, index %d: got %v", j, got)
		}
	}
	if got := r.Peek(m.signal(1, 0, 0, small(9), 51)); got != Blocked {
		t.Fatalf("the remaining room goes to the previous epoch row, got %v", got)
	}
	if got := r.Peek(m.signal(1, 0, 1, small(9), 52)); got != Fresh {
		t.Fatalf("keys past the cap stay unlisted, got %v", got)
	}
}

func TestCommitBlockBlacklistsAtMostItsBudget(t *testing.T) {
	cfg := testConfig()
	cfg.BlacklistsPerBlock = 1
	r := newTestRegistry(t, cfg, 0)
	rng := rand.New(rand.NewSource(19))
	members := []member{newMember(rng), newMember(rng), newMember(rng), newMember(rng)}
	var b budget
	for i, m := range members {
		if got, _ := r.Commit(m.signal(0, 0, 0, small(1), uint64(i)), b.take); got != Admitted {
			t.Fatalf("member %d commit: got %v", i, got)
		}
	}
	block := []Signal{members[0].signal(0, 0, 0, small(2), 10), members[1].signal(0, 0, 0, small(2), 11), members[2].signal(0, 0, 0, small(2), 12)}
	evidence, err := r.CommitBlock(0, block)
	if err != nil || len(evidence) != 3 {
		t.Fatalf("every committed double signal must be evidenced, got %d, %v", len(evidence), err)
	}
	if got := r.Stats(); got.Slashed != 3 || got.Bad != 3 || got.Blocked != 2*3 || got.Overflows != 2 {
		t.Fatalf("one block may compute one blacklist (2 epochs of 3) and must count the rest, got %+v", got)
	}
	unlisted := members[2]
	if got, _ := r.Commit(unlisted.signal(0, 0, 1, small(1), 20), b.take); got != Admitted {
		t.Fatalf("an unlisted key of a member past the budget is admitted once, got %v", got)
	}
	if got := r.Peek(unlisted.signal(0, 0, 1, small(7), 21)); got != Blocked {
		t.Fatalf("a member past the budget is still recorded, got %v", got)
	}
	if evidence, err := r.CommitBlock(1, []Signal{members[3].signal(0, 0, 0, small(2), 13)}); err != nil || len(evidence) != 1 || r.Stats().Blocked != 4*3 {
		t.Fatalf("the budget is per block, got %d evidence, %v, %+v", len(evidence), err, r.Stats())
	}
}

func TestDoubleSignalIsEvidencedWithAFullPendingSet(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPending = 1
	r := newTestRegistry(t, cfg, 0)
	rng := rand.New(rand.NewSource(16))
	m := newMember(rng)
	var b budget
	if got, _ := r.Commit(m.signal(0, 0, 0, small(1), 1), b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	conflicting := m.signal(0, 0, 0, small(2), 2)
	if got := r.Peek(conflicting); got != DoubleSignal {
		t.Fatalf("a full pending set must not hide a double signal at peek, got %v", got)
	}
	if got, ev := r.Commit(conflicting, b.take); got != DoubleSignal || ev == nil || ev.A0 != m.a0 {
		t.Fatalf("evidence must not depend on pending room, got %v, %+v", got, ev)
	}
	if got := r.Peek(newMember(rng).signal(0, 0, 0, small(1), 3)); got != PendingFull {
		t.Fatalf("a fresh signal must still see the full pending set, got %v", got)
	}
}

func TestNewRegistryRejectsUnsafeConfigs(t *testing.T) {
	valid := testConfig()
	if _, err := NewRegistry(valid, 0); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	mutations := map[string]func(*Config){
		"zero epoch length":           func(c *Config) { c.EpochHeights = 0 },
		"zero block cap":              func(c *Config) { c.BlockCap = 0 },
		"no tiers":                    func(c *Config) { c.Quotas = nil },
		"zero quota":                  func(c *Config) { c.Quotas = []uint32{0} },
		"quota above the maximum":     func(c *Config) { c.Quotas = []uint32{MaxQuota + 1}; c.MaxBlocked = 3 * (MaxQuota + 1) },
		"huge quota":                  func(c *Config) { c.Quotas = []uint32{math.MaxUint32}; c.MaxBlocked = math.MaxInt },
		"no pending room":             func(c *Config) { c.MaxPending = 0 },
		"blacklist smaller than 3k_t": func(c *Config) { c.MaxBlocked = 3*5 - 1 },
		"no blacklist budget":         func(c *Config) { c.BlacklistsPerBlock = 0 },
		"negative blacklist cap":      func(c *Config) { c.MaxBlocked = -1 },
	}
	for name, mutate := range mutations {
		cfg := testConfig()
		mutate(&cfg)
		if _, err := NewRegistry(cfg, 0); !errors.Is(err, ErrConfig) {
			t.Fatalf("%s: got %v, want ErrConfig", name, err)
		}
	}
}

func TestSpendNullifiersStayPendingUntilReleased(t *testing.T) {
	rng := rand.New(rand.NewSource(10))
	r := newTestRegistry(t, testConfig(), 0)
	alice, bob := newMember(rng), newMember(rng)
	var b budget

	a := alice.signal(0, 0, 0, small(1), 1)
	a.Spends = []Element{small(100), small(101)}
	bb := bob.signal(0, 0, 0, small(1), 2)
	bb.Spends = []Element{small(101), small(102)}

	if got, _ := r.Commit(a, b.take); got != Admitted {
		t.Fatalf("commit a: got %v", got)
	}
	if got := r.Peek(bb); got != SpendConflict {
		t.Fatalf("a pending input nullifier must conflict, got %v", got)
	}
	if got, _ := r.Commit(bb, b.take); got != SpendConflict || b.taken.Load() != 1 {
		t.Fatalf("a spend conflict must take no token, got %v, %d taken", got, b.taken.Load())
	}
	r.Release(a.Tx)
	if got, _ := r.Commit(bb, b.take); got != Admitted {
		t.Fatalf("after release the spend must be free, got %v", got)
	}
	if _, err := r.CommitBlock(0, []Signal{bb}); err != nil {
		t.Fatalf("commit block: %v", err)
	}
	c := alice.signal(0, 0, 1, small(1), 3)
	c.Spends = []Element{small(102)}
	if got := r.Peek(c); got != Fresh || r.Stats().Pending != 0 {
		t.Fatalf("an included transaction must release its pending entries, got %v, %+v", got, r.Stats())
	}

	repeated := alice.signal(0, 0, 2, small(1), 4)
	repeated.Spends = []Element{small(7), small(7)}
	if got := r.Peek(repeated); got != Malformed {
		t.Fatalf("nf_1 = nf_2 must be malformed, got %v", got)
	}
}

func TestMalformedAndStaleSignalsAreRejected(t *testing.T) {
	m := newMember(rand.New(rand.NewSource(11)))
	var b budget

	r := newTestRegistry(t, testConfig(), 50)
	zeroX := m.signal(5, 0, 0, small(1), 1)
	zeroX.X = Element{}
	cases := []struct {
		name string
		s    Signal
		want Status
	}{
		{"zero x", zeroX, Malformed},
		{"negative tier", m.signal(5, -1, 0, small(1), 2), Malformed},
		{"unknown tier", m.signal(5, 2, 0, small(1), 3), Malformed},
		{"two epochs old", m.signal(3, 0, 0, small(1), 4), StaleEpoch},
		{"future epoch", m.signal(6, 0, 0, small(1), 5), StaleEpoch},
		{"previous epoch", m.signal(4, 0, 0, small(1), 6), Fresh},
		{"current epoch", m.signal(5, 0, 0, small(1), 7), Fresh},
	}
	for _, tc := range cases {
		if got := r.Peek(tc.s); got != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		if tc.want == Fresh {
			continue
		}
		if got, _ := r.Commit(tc.s, b.take); got != tc.want || b.taken.Load() != 0 {
			t.Fatalf("%s: commit got %v with %d taken", tc.name, got, b.taken.Load())
		}
	}

	genesis := newTestRegistry(t, testConfig(), 0)
	if got := genesis.Peek(m.signal(math.MaxUint64, 0, 0, small(1), 8)); got != StaleEpoch {
		t.Fatalf("the previous epoch of epoch 0 must not wrap around, got %v", got)
	}
}

func TestEvidenceRequiresSharesThatOpenTheNullifier(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	m := newMember(rand.New(rand.NewSource(12)))
	var b budget
	honest := m.signal(0, 0, 1, small(91), 1)
	if got, _ := r.Commit(honest, b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	forged := honest
	forged.X, forged.Y, forged.Tx = small(92), small(93), txHash(2)
	if got, ev := r.Commit(forged, b.take); got != DoubleSignal || ev != nil {
		t.Fatalf("shares that do not open the nullifier must yield no evidence, got %v, %+v", got, ev)
	}
	if got := r.Stats(); got.Blocked != 0 || got.Bad != 0 || got.Slashed != 0 || got.Pending != 1 {
		t.Fatalf("a forged conflict must block and record nothing, got %+v", got)
	}
	if !r.Recheck(honest.Tx) {
		t.Fatalf("the honest transaction must survive a forged conflict")
	}
}

func TestExpiredPendingEntriesAreReleased(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	m := newMember(rand.New(rand.NewSource(13)))
	var b budget
	s := m.signal(0, 0, 0, small(1), 1)
	s.Spends = []Element{small(500)}
	if got, _ := r.Commit(s, b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	commitEmpty(t, r, 0, 10, s.Tx)
	if !r.Recheck(s.Tx) {
		t.Fatalf("a previous epoch tag is still accepted")
	}
	commitEmpty(t, r, 10, 20, s.Tx)
	if got := r.Stats(); got.Pending != 0 {
		t.Fatalf("entries older than the previous epoch must be released, got %+v", got)
	}
	if r.Recheck(s.Tx) {
		t.Fatalf("an expired transaction must fail recheck")
	}
	reuse := m.signal(2, 0, 0, small(1), 2)
	reuse.Spends = []Element{small(500)}
	if got := r.Peek(reuse); got != Fresh {
		t.Fatalf("an expired entry must free its input nullifiers, got %v", got)
	}
}

func TestEntriesNotRecheckedAreReleasedAtTheNextBlock(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	rng := rand.New(rand.NewSource(21))
	m, other := newMember(rng), newMember(rng)
	var b budget
	orphan := m.signal(0, 0, 0, small(1), 1)
	orphan.Spends = []Element{small(500), small(501)}
	kept := other.signal(0, 0, 0, small(1), 2)
	for _, s := range []Signal{orphan, kept} {
		if got, _ := r.Commit(s, b.take); got != Admitted {
			t.Fatalf("commit: got %v", got)
		}
	}

	if _, err := r.CommitBlock(0, nil); err != nil {
		t.Fatalf("block 0: %v", err)
	}
	if !r.Recheck(kept.Tx) {
		t.Fatalf("a rechecked transaction must be kept")
	}
	rebuilt := m.signal(0, 0, 1, small(2), 3)
	rebuilt.Spends = orphan.Spends
	if got := r.Peek(orphan); got != Rebroadcast {
		t.Fatalf("until the next block the orphan still holds its entry, got %v", got)
	}
	if got := r.Peek(rebuilt); got != SpendConflict {
		t.Fatalf("until the next block the orphan still holds its inputs, got %v", got)
	}

	if _, err := r.CommitBlock(1, nil); err != nil {
		t.Fatalf("block 1: %v", err)
	}
	if got := r.Peek(orphan); got != Fresh {
		t.Fatalf("an entry neither admitted nor rechecked since the last block must be released, got %v", got)
	}
	if got := r.Peek(rebuilt); got != Fresh {
		t.Fatalf("the released orphan must free its input nullifiers for a rebuilt transaction, got %v", got)
	}
	if got := r.Stats().Pending; got != 1 {
		t.Fatalf("the rechecked transaction must survive the sweep, got %d pending", got)
	}
	if _, err := r.CommitBlock(2, nil); err != nil || r.Stats().Pending != 0 {
		t.Fatalf("a transaction not rechecked after block 1 must be released at block 2, got %v, %+v", err, r.Stats())
	}
}

func TestEntryAdmittedSinceTheLastBlockSurvivesTheSweep(t *testing.T) {
	r := newTestRegistry(t, testConfig(), 0)
	s := newMember(rand.New(rand.NewSource(23))).signal(0, 0, 0, small(1), 1)
	var b budget
	commitEmpty(t, r, 0, 3)
	if got, _ := r.Commit(s, b.take); got != Admitted {
		t.Fatalf("commit: got %v", got)
	}
	if _, err := r.CommitBlock(3, nil); err != nil {
		t.Fatalf("block 3: %v", err)
	}
	if !r.Recheck(s.Tx) || r.Stats().Pending != 1 {
		t.Fatalf("an entry admitted since the previous block commit must survive the sweep to its first recheck, got %+v", r.Stats())
	}
}

func TestCommitBlockConflictsPastTheBudgetSkipHashing(t *testing.T) {
	const quota = 64
	cfg := Config{EpochHeights: 10, BlockCap: 16, Quotas: []uint32{quota}, MaxPending: 64, MaxBlocked: 3 * quota * 16, BlacklistsPerBlock: 1}
	r := newTestRegistry(t, cfg, 0)
	rng := rand.New(rand.NewSource(22))
	var b budget
	members := make([]member, 9)
	block := make([]Signal, len(members))
	for i := range members {
		members[i] = newMember(rng)
		if got, _ := r.Commit(members[i].signal(0, 0, quota-1, small(1), uint64(i)), b.take); got != Admitted {
			t.Fatalf("member %d commit: got %v", i, got)
		}
		block[i] = members[i].signal(0, 0, quota-1, small(2), uint64(100+i))
	}
	perDerivation := testing.AllocsPerRun(20, func() { Nullifier(A1(members[0].a0, 0, 1)) })

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	evidence, err := r.CommitBlock(0, block)
	runtime.ReadMemStats(&after)
	if err != nil || len(evidence) != len(members) {
		t.Fatalf("every conflict must be evidenced, got %d, %v", len(evidence), err)
	}
	oneBlacklist := float64(2*quota) * perDerivation
	if got := float64(after.Mallocs - before.Mallocs); got > oneBlacklist+float64(quota)*perDerivation {
		t.Fatalf("conflicts past the blacklist budget must cost no hashing: %v allocations against %v for the one budgeted blacklist", got, oneBlacklist)
	}
}

func TestConcurrentRegistryUseIsRaceFree(t *testing.T) {
	cfg := Config{EpochHeights: 4, BlockCap: 2, Quotas: []uint32{4}, MaxPending: 16, MaxBlocked: 4096, BlacklistsPerBlock: 2}
	r := newTestRegistry(t, cfg, 0)
	rng := rand.New(rand.NewSource(14))
	members := make([]member, 6)
	for i := range members {
		members[i] = newMember(rng)
	}
	var b budget
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			local := rand.New(rand.NewSource(int64(100 + g)))
			for i := 0; i < 150; i++ {
				m := members[local.Intn(len(members))]
				s := m.signal(r.Stats().Epoch, 0, uint32(local.Intn(4)), small(uint64(1+local.Intn(3))), uint64(g*1000+i))
				switch local.Intn(4) {
				case 0:
					r.Peek(s)
				case 1, 2:
					if got, _ := r.Commit(s, b.take); got == Admitted {
						admitted.Add(1)
					}
				default:
					r.Recheck(txHash(uint64(local.Intn(g*1000 + i + 1))))
					r.Release(txHash(uint64(local.Intn(g*1000 + i + 1))))
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for h := uint64(0); h < 40; h++ {
			if _, err := r.CommitBlock(h, nil); err != nil {
				t.Errorf("block %d: %v", h, err)
			}
		}
	}()
	wg.Wait()

	if admitted.Load() == 0 || b.taken.Load() != admitted.Load() {
		t.Fatalf("every token must belong to exactly one admission: %d taken, %d admitted", b.taken.Load(), admitted.Load())
	}
	if got := r.Stats(); got.Pending > cfg.MaxPending || got.Blocked > cfg.MaxBlocked {
		t.Fatalf("bounds violated under concurrency: %+v", got)
	}
}
