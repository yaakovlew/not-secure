package aes

import (
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

func HTTPAESClient(key []byte) *http.Client {
	aesCrypto, err := NewAESCrypto(key)
	if err != nil {
		return nil
	}

	return communication.NewSymetricCryptoClient(key, aesCrypto)
}
