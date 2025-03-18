package des

import (
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

func HTTPDESClient(key []byte) *http.Client {
	desCrypto, err := NewDESCrypto(key)
	if err != nil {
		return nil
	}

	return communication.NewSymetricCryptoClient(key, desCrypto)
}
