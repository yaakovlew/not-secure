package connection

import (
	"net"
	"time"
)

type Encryption interface {
	InitCrypto() (Encryption, error)
	Encrypt(text []byte) ([]byte, error)
	Decrypt(text []byte) ([]byte, error)
}

type SymetricCryptoConn struct {
	net.Conn

	encryption Encryption
}

func NewSymetricCryptoConn(conn net.Conn, encryption Encryption) (*SymetricCryptoConn, error) {
	return &SymetricCryptoConn{
		Conn:       conn,
		encryption: encryption,
	}, nil
}

func (e *SymetricCryptoConn) Read(b []byte) (n int, err error) {
	ciphertext := make([]byte, len(b))
	n, err = e.Conn.Read(ciphertext)
	if err != nil {
		return n, err
	}

	if data, err := e.encryption.Decrypt(ciphertext[:n]); err != nil {
		return n, err
	} else {
		copy(b, data)
	}

	return n, nil
}

func (e *SymetricCryptoConn) Write(b []byte) (n int, err error) {
	ciphertext, err := e.encryption.Encrypt(b)
	if err != nil {
		return n, err
	}

	return e.Conn.Write(ciphertext)
}

func (e *SymetricCryptoConn) Close() error {
	return e.Conn.Close()
}

func (e *SymetricCryptoConn) LocalAddr() net.Addr {
	return e.Conn.LocalAddr()
}

func (e *SymetricCryptoConn) RemoteAddr() net.Addr {
	return e.Conn.RemoteAddr()
}

func (e *SymetricCryptoConn) SetDeadline(t time.Time) error {
	return e.Conn.SetDeadline(t)
}

func (e *SymetricCryptoConn) SetReadDeadline(t time.Time) error {
	return e.Conn.SetReadDeadline(t)
}

func (e *SymetricCryptoConn) SetWriteDeadline(t time.Time) error {
	return e.Conn.SetWriteDeadline(t)
}
