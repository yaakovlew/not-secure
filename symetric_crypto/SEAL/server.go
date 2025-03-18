package seal

import (
	"context"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

type SEALServer struct {
	server *communication.SymetricCryptoHTTPServer
}

func NewSEALServer(handler http.Handler, key []byte) *SEALServer {
	sealCrypto, err := NewSEALCrypto(key)
	if err != nil {
		return nil
	}

	return &SEALServer{
		server: communication.NewSymetricCryptoHTTPServer(handler, key, sealCrypto),
	}
}

func (s *SEALServer) Start(addr string) error {
	return s.server.Start(addr)
}

func (s *SEALServer) Stop(ctx context.Context) error {
	return s.server.Stop(ctx)
}
