package communication

import (
	"context"
	"crypto/cipher"
	"net"
	"net/http"
)

type SecureHTTPServer struct {
	server *http.Server
	key    []byte

	initFunc func(key []byte) (cipher.Stream, error)
}

func NewSecureHTTPServer(handler http.Handler, key []byte, initFunc func(key []byte) (cipher.Stream, error)) *SecureHTTPServer {
	return &SecureHTTPServer{
		server: &http.Server{
			Handler: handler,
		},

		key: key,

		initFunc: initFunc,
	}
}

func (s *SecureHTTPServer) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	encryptedLn := NewSymmetriCryptoListener(ln, s.key, s.initFunc)

	if err := s.server.Serve(encryptedLn); err != nil {
		return err
	}

	return nil
}

func (s *SecureHTTPServer) Stop(ctx context.Context) (err error) {
	err = s.server.Shutdown(ctx)

	return
}
