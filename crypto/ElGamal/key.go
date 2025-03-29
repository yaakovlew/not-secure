package elgamal

import (
	"crypto/rand"
	"math/big"
)

type PrivateKey struct {
	PublicKey
	X *big.Int
}

type PublicKey struct {
	G, P, Y *big.Int
}

func GenerateKeys(str string) (*PrivateKey, error) {
	p, _ := new(big.Int).SetString(str, 16)

	g := big.NewInt(2)

	x, err := rand.Int(rand.Reader, new(big.Int).Sub(p, big.NewInt(2)))
	if err != nil {
		return nil, err
	}
	x.Add(x, big.NewInt(1))

	y := new(big.Int).Exp(g, x, p)

	return &PrivateKey{
		PublicKey: PublicKey{
			G: g,
			P: p,
			Y: y,
		},
		X: x,
	}, nil
}
