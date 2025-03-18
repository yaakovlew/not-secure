package des

import (
	"context"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

type DESServer struct {
	server *communication.SymetricCryptoHTTPServer
}

func NewDESServer(handler http.Handler, key []byte) *DESServer {
	desCrypto, err := NewDESCrypto(key)
	if err != nil {
		return nil
	}

	return &DESServer{
		server: communication.NewSymetricCryptoHTTPServer(handler, key, desCrypto),
	}
}

func (s *DESServer) Start(addr string) error {
	return s.server.Start(addr)
}

func (s *DESServer) Stop(ctx context.Context) error {
	return s.server.Stop(ctx)
}
