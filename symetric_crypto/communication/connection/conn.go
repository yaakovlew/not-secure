package connection

import (
	"crypto/cipher"
	"net"
	"time"
)

type StreamCryptoConn struct {
	net.Conn

	stream cipher.Stream
}

func NewStreamCryptoConn(conn net.Conn, stream cipher.Stream) (*StreamCryptoConn, error) {
	return &StreamCryptoConn{
		Conn:   conn,
		stream: stream,
	}, nil
}

func (e *StreamCryptoConn) Read(b []byte) (n int, err error) {
	ciphertext := make([]byte, len(b))
	n, err = e.Conn.Read(ciphertext)
	if err != nil {
		return n, err
	}

	e.stream.XORKeyStream(b[:n], ciphertext[:n])

	return n, nil
}

func (e *StreamCryptoConn) Write(b []byte) (n int, err error) {
	ciphertext := make([]byte, len(b))
	e.stream.XORKeyStream(ciphertext, b)

	return e.Conn.Write(ciphertext)
}

func (e *StreamCryptoConn) Close() error {
	return e.Conn.Close()
}

func (e *StreamCryptoConn) LocalAddr() net.Addr {
	return e.Conn.LocalAddr()
}

func (e *StreamCryptoConn) RemoteAddr() net.Addr {
	return e.Conn.RemoteAddr()
}

func (e *StreamCryptoConn) SetDeadline(t time.Time) error {
	return e.Conn.SetDeadline(t)
}

func (e *StreamCryptoConn) SetReadDeadline(t time.Time) error {
	return e.Conn.SetReadDeadline(t)
}

func (e *StreamCryptoConn) SetWriteDeadline(t time.Time) error {
	return e.Conn.SetWriteDeadline(t)
}
