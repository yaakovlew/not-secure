package communication

import (
	"context"
	"net"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

type SecureHTTPServer struct {
	server *http.Server
	key    []byte

	encryption connection.Encryption
}

func NewSecureHTTPServer(handler http.Handler, key []byte, encryption connection.Encryption) *SecureHTTPServer {
	return &SecureHTTPServer{
		server: &http.Server{
			Handler: handler,
		},

		key: key,

		encryption: encryption,
	}
}

func (s *SecureHTTPServer) Start(addr string) error {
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

func (s *SecureHTTPServer) Stop(ctx context.Context) (err error) {
	err = s.server.Shutdown(ctx)

	return
}
