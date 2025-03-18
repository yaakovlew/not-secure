package communication

import (
	"context"
	"net"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

type SymetricCryptoHTTPServer struct {
	server *http.Server
	key    []byte

	encryption connection.Encryption
}

func NewSymetricCryptoHTTPServer(handler http.Handler, key []byte, encryption connection.Encryption) *SymetricCryptoHTTPServer {
	return &SymetricCryptoHTTPServer{
		server: &http.Server{
			Handler: handler,
		},

		key: key,

		encryption: encryption,
	}
}

func (s *SymetricCryptoHTTPServer) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	encryptedLn := NewSymmetriCryptoListener(ln, s.key, s.encryption)

	if err := s.server.Serve(encryptedLn); err != nil {
		return err
	}

	return nil
}

func (s *SymetricCryptoHTTPServer) Stop(ctx context.Context) (err error) {
	err = s.server.Shutdown(ctx)

	return
}
