package main

import (
	"crypto/rand"
	"crypto/rsa"
)

var privKey *rsa.PrivateKey

func init() {
	prikey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	privKey = prikey
}
