package communication

import (
	"context"
	"net"
	"net/http"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

func NewSymetricCryptoClient(key []byte, encryption connection.Encryption) *http.Client {
	dialer := &net.Dialer{}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}

			encryption, err = encryption.InitCrypto()
			if err != nil {
				return nil, err
			}

			encConn, err := connection.NewSymetricCryptoConn(conn, encryption)
			if err != nil {
				return nil, err
			}

			return encConn, err
		},
	}

	client := &http.Client{
		Transport: transport,
	}

	return client
}
