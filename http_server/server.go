package server

import (
	"context"
	"net"
	"net/http"

	"github.com/yaakovlew/not_secure/crypto/communication"
	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

type CryptoHTTPServer struct {
	server *http.Server
	key    []byte

	encryption connection.Encryption
}

func NewCryptoHTTPServer(server *http.Server, encryption connection.Encryption, key []byte) *CryptoHTTPServer {
	return &CryptoHTTPServer{
		server: server,

		key: key,

		encryption: encryption,
	}
}

func (s *CryptoHTTPServer) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	encryptedLn := communication.NewCryptoListener(ln, s.key, s.encryption)

	if err := s.server.Serve(encryptedLn); err != nil {
		return err
	}

	return nil
}

func (s *CryptoHTTPServer) Stop(ctx context.Context) (err error) {
	err = s.server.Shutdown(ctx)

	return
}
