package client

import (
	"crypto/cipher"
	"net/http"

	streamcrypto "not-secure/internal/adapter/stream_crypto"
)

func HTTPStreamClient(stream cipher.Stream) *http.Client {
	return streamcrypto.NewStreamCryptoClient(stream)
}
