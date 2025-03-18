package des3

import (
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

func HTTPDES3Client(key []byte) *http.Client {
	des3Crypto, err := NewTripleDESCrypto(key)
	if err != nil {
		return nil
	}

	return communication.NewSymetricCryptoClient(key, des3Crypto)
}
