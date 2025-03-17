package streamcrypto

import (
	"crypto/cipher"
	"net"
)

type StreamCryptoListener struct {
	net.Listener

	stream cipher.Stream
}

func NewStreamCryptoListener(ln net.Listener, stream cipher.Stream) *StreamCryptoListener {
	return &StreamCryptoListener{
		Listener: ln,
	}
}

func (el *StreamCryptoListener) Accept() (net.Conn, error) {
	conn, err := el.Listener.Accept()
	if err != nil {
		return nil, err
	}

	return NewStreamCryptoConn(conn, el.stream)
}
