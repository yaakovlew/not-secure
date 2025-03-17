package aes

import (
	"net/http"

	"not-secure/symetric_crypto/communication"
)

func HTTPAESClient(key []byte) *http.Client {
	return communication.NewStreamCryptoClient(key, initNewAESStream)
}
