package seal

import (
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

func HTTPSEALClient(key []byte) *http.Client {
	sealCrypto, err := NewSEALCrypto(key)
	if err != nil {
		return nil
	}

	return communication.NewSymetricCryptoClient(key, sealCrypto)
}
