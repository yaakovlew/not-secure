package client

import (
	"context"
	"net"
	"net/http"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

func NewCryptoClient(encryption connection.Encryption, key []byte) *http.Client {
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

			encConn, err := connection.NewCryptoConn(conn, encryption)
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
