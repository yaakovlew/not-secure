package connection

import (
	"net"
	"time"
)

const (
	MaxBUFFSize = 4096
)

type Encryption interface {
	InitCrypto() (Encryption, error)
	Encrypt(isOnlyOnePackage bool, text []byte) ([]byte, error)
	Decrypt(isOnlyOnePackage bool, text []byte) ([]byte, error)

	IsHasToReturnSmth() bool
	GetReadBuff() []byte
	GetWriteBuff() []byte
}

type CryptoConn struct {
	net.Conn

	encryption Encryption
}

func NewCryptoConn(conn net.Conn, encryption Encryption) (*CryptoConn, error) {
	return &CryptoConn{
		Conn:       conn,
		encryption: encryption,
	}, nil
}

func (e *CryptoConn) Read(b []byte) (n int, err error) {
	ciphertext := make([]byte, len(b))

	if !e.encryption.IsHasToReturnSmth() {
		n, err = e.Conn.Read(ciphertext)
		if err != nil {
			return n, err
		}
	}

	if data, err := e.encryption.Decrypt(false, ciphertext[:n]); err != nil {
		return n, err
	} else {
		copy(b, data)

		return len(data), nil
	}
}

func (e *CryptoConn) Write(b []byte) (n int, err error) {
	ciphertext, err := e.encryption.Encrypt(false, b)
	if err != nil {
		return n, err
	}

	if _, err := e.Conn.Write(ciphertext); err != nil {
		return n, err
	}

	return len(b), nil
}

func (e *CryptoConn) Close() error {
	return e.Conn.Close()
}

func (e *CryptoConn) LocalAddr() net.Addr {
	return e.Conn.LocalAddr()
}

func (e *CryptoConn) RemoteAddr() net.Addr {
	return e.Conn.RemoteAddr()
}

func (e *CryptoConn) SetDeadline(t time.Time) error {
	return e.Conn.SetDeadline(t)
}

func (e *CryptoConn) SetReadDeadline(t time.Time) error {
	return e.Conn.SetReadDeadline(t)
}

func (e *CryptoConn) SetWriteDeadline(t time.Time) error {
	return e.Conn.SetWriteDeadline(t)
}
