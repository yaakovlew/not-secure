package des3

import (
	"context"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication"
)

type DES3Server struct {
	server *communication.SymetricCryptoHTTPServer
}

func NewDES3Server(handler http.Handler, key []byte) *DES3Server {
	des3Crypto, err := NewTripleDESCrypto(key)
	if err != nil {
		return nil
	}

	return &DES3Server{
		server: communication.NewSymetricCryptoHTTPServer(handler, key, des3Crypto),
	}
}

func (s *DES3Server) Start(addr string) error {
	return s.server.Start(addr)
}

func (s *DES3Server) Stop(ctx context.Context) error {
	return s.server.Stop(ctx)
}
