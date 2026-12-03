package rln

import (
	"errors"
	"math/big"

	"github.com/iden3/go-iden3-crypto/constants"
	"github.com/iden3/go-iden3-crypto/poseidon"
)

var (
	ErrNonCanonical = errors.New("rln: not a canonical field element")
	ErrZeroX        = errors.New("rln: share has x = 0")
	ErrEqualX       = errors.New("rln: shares have equal x")
)

var fieldOrder = new(big.Int).Set(constants.Q)

var (
	tagA1        = domainTag("aporia/a1")
	tagNullifier = domainTag("aporia/rln")
)

type Element struct{ be [32]byte }

func ElementFromBytes(b []byte) (Element, error) {
	var e Element
	if len(b) != len(e.be) || new(big.Int).SetBytes(b).Cmp(fieldOrder) >= 0 {
		return Element{}, ErrNonCanonical
	}
	copy(e.be[:], b)
	return e, nil
}

func ElementFromBig(v *big.Int) (Element, error) {
	var e Element
	if !canonical(v) {
		return Element{}, ErrNonCanonical
	}
	v.FillBytes(e.be[:])
	return e, nil
}

func (e Element) Big() *big.Int { return new(big.Int).SetBytes(e.be[:]) }

func (e Element) Bytes() [32]byte { return e.be }

func (e Element) IsZero() bool { return e == (Element{}) }

func canonical(v *big.Int) bool {
	return v != nil && v.Sign() >= 0 && v.Cmp(fieldOrder) < 0
}

func Recover(x1, y1, x2, y2 *big.Int) (*big.Int, error) {
	for _, v := range []*big.Int{x1, y1, x2, y2} {
		if !canonical(v) {
			return nil, ErrNonCanonical
		}
	}
	if x1.Sign() == 0 || x2.Sign() == 0 {
		return nil, ErrZeroX
	}
	if x1.Cmp(x2) == 0 {
		return nil, ErrEqualX
	}
	num := new(big.Int).Mul(x1, y2)
	num.Sub(num, new(big.Int).Mul(x2, y1))
	den := new(big.Int).Sub(x1, x2)
	den.Mod(den, fieldOrder)
	num.Mul(num, new(big.Int).ModInverse(den, fieldOrder))
	return num.Mod(num, fieldOrder), nil
}

func A1(a0 Element, epoch uint64, j uint32) Element {
	return mustHash(tagA1, a0.Big(), new(big.Int).SetUint64(epoch), new(big.Int).SetUint64(uint64(j)))
}

func Nullifier(a1 Element) Element {
	return mustHash(tagNullifier, a1.Big())
}

func domainTag(name string) *big.Int {
	return new(big.Int).SetBytes([]byte(name))
}

func mustHash(tag *big.Int, inputs ...*big.Int) Element {
	h, err := poseidon.HashWithState(inputs, tag)
	if err != nil {
		panic(err)
	}
	e, err := ElementFromBig(h)
	if err != nil {
		panic(err)
	}
	return e
}
