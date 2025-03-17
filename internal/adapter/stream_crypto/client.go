package streamcrypto

import (
	"context"
	"crypto/cipher"
	"net"
	"net/http"
)

func NewStreamCryptoClient(stream cipher.Stream) *http.Client {
	dialer := &net.Dialer{}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}

			encConn, err := NewStreamCryptoConn(conn, stream)

			return encConn, err
		},
	}

	client := &http.Client{
		Transport: transport,
	}

	return client
}
