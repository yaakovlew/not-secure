package aes

import (
	"context"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

type AESServer struct {
	server *communication.SecureHTTPServer
}

func NewAESServer(handler http.Handler, key []byte) *AESServer {
	aesCrypto, err := NewAESCrypto(key)
	if err != nil {
		return nil
	}

	return &AESServer{
		server: communication.NewSecureHTTPServer(handler, key, aesCrypto),
	}
}

func (s *AESServer) Start(addr string) error {
	return s.server.Start(addr)
}

func (s *AESServer) Stop(ctx context.Context) error {
	return s.server.Stop(ctx)
}
