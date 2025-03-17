package communication

import (
	"crypto/cipher"
	"net"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

type SymmetricCryptoListener struct {
	net.Listener

	key      []byte
	initFunc func(key []byte) (cipher.Stream, error)
}

func NewSymmetriCryptoListener(ln net.Listener, key []byte, initNewConn func(key []byte) (cipher.Stream, error)) *SymmetricCryptoListener {
	return &SymmetricCryptoListener{
		Listener: ln,

		key:      key,
		initFunc: initNewConn,
	}
}

func (el *SymmetricCryptoListener) Accept() (net.Conn, error) {
	conn, err := el.Listener.Accept()
	if err != nil {
		return nil, err
	}

	stream, err := el.initFunc(el.key)
	if err != nil {
		return nil, err
	}

	return connection.NewStreamCryptoConn(conn, stream)
}
