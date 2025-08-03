package elgamal

import (
	elgamal "github.com/yaakovlew/not_secure/crypto/ElGamal"
)

var privKey *elgamal.PrivateKey

func init() {
	priKey, err := elgamal.GenerateKeys("abcd")
	if err != nil {
		panic(err)
	}

	privKey = priKey
}
