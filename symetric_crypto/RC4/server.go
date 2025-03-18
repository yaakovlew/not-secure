package seal

import (
	"context"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

type RC4Server struct {
	server *communication.SymetricCryptoHTTPServer
}

func NewRC4Server(handler http.Handler, key []byte) *RC4Server {
	rc4Crypto, err := NewRC4Crypto(key)
	if err != nil {
		return nil
	}

	return &RC4Server{
		server: communication.NewSymetricCryptoHTTPServer(handler, key, rc4Crypto),
	}
}

func (s *RC4Server) Start(addr string) error {
	return s.server.Start(addr)
}

func (s *RC4Server) Stop(ctx context.Context) error {
	return s.server.Stop(ctx)
}
