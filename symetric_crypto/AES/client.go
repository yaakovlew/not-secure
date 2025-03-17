package aes

import (
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

func HTTPAESClient(key []byte) *http.Client {
	return communication.NewStreamCryptoClient(key, initNewAESStream)
}
