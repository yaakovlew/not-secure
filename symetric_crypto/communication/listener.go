package communication

import (
	"net"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

type SymmetricCryptoListener struct {
	net.Listener

	key        []byte
	encryption connection.Encryption
}

func NewSymmetriCryptoListener(ln net.Listener, key []byte, encryption connection.Encryption) *SymmetricCryptoListener {
	return &SymmetricCryptoListener{
		Listener: ln,

		key:        key,
		encryption: encryption,
	}
}

func (el SymmetricCryptoListener) Accept() (net.Conn, error) {
	conn, err := el.Listener.Accept()
	if err != nil {
		return nil, err
	}

	el.encryption, err = el.encryption.InitCrypto()
	if err != nil {
		return nil, err
	}

	return connection.NewSymetricCryptoConn(conn, el.encryption)
}
