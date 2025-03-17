package communication

import (
	"context"
	"crypto/cipher"
	"net"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

func NewStreamCryptoClient(key []byte, initNewConn func(key []byte) (cipher.Stream, error)) *http.Client {
	dialer := &net.Dialer{}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}

			stream, err := initNewConn(key)
			if err != nil {
				return nil, err
			}

			encConn, err := connection.NewStreamCryptoConn(conn, stream)

			return encConn, err
		},
	}

	client := &http.Client{
		Transport: transport,
	}

	return client
}
