package server

import (
	"context"
	"crypto/cipher"
	"net"
	"net/http"

	streamcrypto "not-secure/internal/adapter/stream_crypto"
)

type SecureHTTPServer struct {
	server *http.Server
	stream cipher.Stream
}

func NewSecureHTTPServer(stream cipher.Stream, handler http.Handler) *SecureHTTPServer {
	return &SecureHTTPServer{
		server: &http.Server{
			Handler: handler,
		},
	}
}

func (s *SecureHTTPServer) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	encryptedLn := streamcrypto.NewStreamCryptoListener(ln, s.stream)

	if err := s.server.Serve(encryptedLn); err != nil {
		return err
	}

	return nil
}

func (s *SecureHTTPServer) Stop(ctx context.Context) (err error) {
	err = s.server.Shutdown(ctx)

	return
}
