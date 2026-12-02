package rln

import (
	"errors"
	"math/big"
	"math/rand"
	"testing"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

func mustElement(t *testing.T, v *big.Int) Element {
	t.Helper()
	e, err := ElementFromBig(v)
	if err != nil {
		t.Fatalf("element %v: %v", v, err)
	}
	return e
}

func reduced(v *big.Int) Element {
	e, err := ElementFromBig(new(big.Int).Mod(v, fieldOrder))
	if err != nil {
		panic(err)
	}
	return e
}

func small(n uint64) Element { return reduced(new(big.Int).SetUint64(n)) }

func randomElement(rng *rand.Rand) Element { return reduced(new(big.Int).Rand(rng, fieldOrder)) }

func randomNonZero(rng *rand.Rand) Element {
	for {
		if e := randomElement(rng); !e.IsZero() {
			return e
		}
	}
}

func shareY(a0, a1, x Element) Element {
	y := new(big.Int).Mul(a1.Big(), x.Big())
	return reduced(y.Add(y, a0.Big()))
}

func TestRecoverReturnsTheSecretOverRandomTrials(t *testing.T) {
	rng := rand.New(rand.NewSource(20261202))
	maxElement := new(big.Int).Sub(fieldOrder, big.NewInt(1))
	edges := []Element{mustElement(t, big.NewInt(0)), mustElement(t, big.NewInt(1)), mustElement(t, maxElement)}

	trials := 0
	for i := 0; i < 3000; i++ {
		a0 := randomElement(rng)
		a1 := randomElement(rng)
		x1, x2 := randomNonZero(rng), randomNonZero(rng)
		switch i % 10 {
		case 0:
			a0 = edges[i%3]
		case 1:
			a1 = edges[(i/10)%3]
		case 2:
			x1, x2 = edges[1], edges[2]
		case 3:
			a1 = A1(a0, uint64(i), uint32(i%7))
		}
		if x1 == x2 {
			continue
		}
		y1, y2 := shareY(a0, a1, x1), shareY(a0, a1, x2)

		got, err := Recover(x1.Big(), y1.Big(), x2.Big(), y2.Big())
		if err != nil {
			t.Fatalf("trial %d: %v", i, err)
		}
		if got.Cmp(a0.Big()) != 0 {
			t.Fatalf("trial %d: recovered %v, want %v", i, got, a0.Big())
		}
		swapped, err := Recover(x2.Big(), y2.Big(), x1.Big(), y1.Big())
		if err != nil || swapped.Cmp(got) != 0 {
			t.Fatalf("trial %d: recovery must not depend on share order, got %v, %v", i, swapped, err)
		}
		trials++
	}
	if trials < 2900 {
		t.Fatalf("too few trials ran: %d", trials)
	}
}

func TestRecoverRejectsZeroEqualAndNonCanonicalInputs(t *testing.T) {
	one, two, three := big.NewInt(1), big.NewInt(2), big.NewInt(3)
	p := new(big.Int).Set(fieldOrder)
	pPlusOne := new(big.Int).Add(fieldOrder, one)
	allOnes := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	minusOne := big.NewInt(-1)

	cases := []struct {
		name           string
		x1, y1, x2, y2 *big.Int
		want           error
	}{
		{"x1 zero", big.NewInt(0), one, two, three, ErrZeroX},
		{"x2 zero", one, two, big.NewInt(0), three, ErrZeroX},
		{"equal x", two, one, two, three, ErrEqualX},
		{"x1 equals p", p, one, two, three, ErrNonCanonical},
		{"y1 equals p", one, p, two, three, ErrNonCanonical},
		{"x2 above p", one, two, pPlusOne, three, ErrNonCanonical},
		{"y2 all ones", one, two, three, allOnes, ErrNonCanonical},
		{"negative x1", minusOne, one, two, three, ErrNonCanonical},
		{"negative y2", one, two, three, minusOne, ErrNonCanonical},
		{"nil y1", one, nil, two, three, ErrNonCanonical},
	}
	for _, tc := range cases {
		got, err := Recover(tc.x1, tc.y1, tc.x2, tc.y2)
		if !errors.Is(err, tc.want) || got != nil {
			t.Fatalf("%s: got (%v, %v), want error %v", tc.name, got, err, tc.want)
		}
	}
}

func TestElementsAreCanonical(t *testing.T) {
	pBytes := fieldOrder.FillBytes(make([]byte, 32))
	if _, err := ElementFromBytes(pBytes); !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("p itself must be rejected, got %v", err)
	}

	five := new(big.Int).Add(fieldOrder, big.NewInt(5)).FillBytes(make([]byte, 32))
	if _, err := ElementFromBytes(five); !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("5 + p is a second encoding of 5 and must be rejected, got %v", err)
	}

	for _, n := range []int{0, 31, 33} {
		if _, err := ElementFromBytes(make([]byte, n)); !errors.Is(err, ErrNonCanonical) {
			t.Fatalf("a %d byte encoding must be rejected, got %v", n, err)
		}
	}

	for _, v := range []*big.Int{nil, big.NewInt(-1), new(big.Int).Set(fieldOrder)} {
		if _, err := ElementFromBig(v); !errors.Is(err, ErrNonCanonical) {
			t.Fatalf("%v must be rejected, got %v", v, err)
		}
	}

	maxElement := new(big.Int).Sub(fieldOrder, big.NewInt(1))
	e := mustElement(t, maxElement)
	b := e.Bytes()
	back, err := ElementFromBytes(b[:])
	if err != nil || back != e || back.Big().Cmp(maxElement) != 0 {
		t.Fatalf("p - 1 must round trip, got %v, %v", back.Big(), err)
	}
	if !(Element{}).IsZero() || e.IsZero() {
		t.Fatalf("IsZero must hold only for zero")
	}
}

func TestPoseidonTagsArePinnedAndSeparated(t *testing.T) {
	circomlib, err := poseidon.Hash([]*big.Int{big.NewInt(1), big.NewInt(2)})
	if err != nil || circomlib.String() != "7853200120776062878684798364095072458815029376092732009249414926327459813530" {
		t.Fatalf("the Poseidon parameters must stay the circomlib ones, got %v, %v", circomlib, err)
	}

	a0 := mustElement(t, big.NewInt(1))
	a1 := A1(a0, 2, 3)
	nf := Nullifier(a1)
	if got := a1.Big().String(); got != pinnedA1 {
		t.Fatalf("H_a1(1, 2, 3) changed: got %s", got)
	}
	if got := nf.Big().String(); got != pinnedNullifier {
		t.Fatalf("H_rln(H_a1(1, 2, 3)) changed: got %s", got)
	}

	untaggedA1, _ := poseidon.Hash([]*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)})
	untaggedNf, _ := poseidon.Hash([]*big.Int{a1.Big()})
	if untaggedA1.Cmp(a1.Big()) == 0 || untaggedNf.Cmp(nf.Big()) == 0 {
		t.Fatalf("the domain tags must change the hash")
	}
	if tagA1.Cmp(tagNullifier) == 0 {
		t.Fatalf("each use needs its own tag")
	}
	if A1(a0, 2, 4) == a1 || A1(a0, 3, 3) == a1 || Nullifier(A1(a0, 2, 4)) == nf {
		t.Fatalf("distinct epochs and message indices must give distinct values")
	}
}

const (
	pinnedA1        = "10137868867326589079336581759938609551852517150653935755201032907117582217578"
	pinnedNullifier = "13155059959266873013142273119037990241313043947019674500763413542948226695337"
)
