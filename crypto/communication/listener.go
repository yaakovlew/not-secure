package communication

import (
	"net"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

type CryptoListener struct {
	net.Listener

	key        []byte
	encryption connection.Encryption
}

func NewCryptoListener(ln net.Listener, key []byte, encryption connection.Encryption) *CryptoListener {
	return &CryptoListener{
		Listener: ln,

		key:        key,
		encryption: encryption,
	}
}

func (el CryptoListener) Accept() (net.Conn, error) {
	conn, err := el.Listener.Accept()
	if err != nil {
		return nil, err
	}

	el.encryption, err = el.encryption.InitCrypto()
	if err != nil {
		return nil, err
	}

	return connection.NewCryptoConn(conn, el.encryption)
}
