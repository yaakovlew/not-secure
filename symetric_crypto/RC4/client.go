package seal

import (
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

func HTTPRC4Client(key []byte) *http.Client {
	rc4Crypto, err := NewRC4Crypto(key)
	if err != nil {
		return nil
	}

	return communication.NewSymetricCryptoClient(key, rc4Crypto)
}
