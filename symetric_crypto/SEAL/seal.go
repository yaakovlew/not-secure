package seal

import (
	"crypto/cipher"
	"crypto/rc4"
	"errors"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

var errInvalidKeySize = errors.New("invalid key size for SEAL: must be between 5 and 32 bytes")

type SEALCrypto struct {
	key    []byte
	stream cipher.Stream
}

func NewSEALCrypto(key []byte) (*SEALCrypto, error) {
	if len(key) < 5 || len(key) > 32 {
		return nil, errInvalidKeySize
	}

	stream, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return &SEALCrypto{
		key:    key,
		stream: stream,
	}, nil
}

func (seal *SEALCrypto) InitCrypto() (connection.Encryption, error) {
	return NewSEALCrypto(seal.key)
}

func (seal *SEALCrypto) Encrypt(text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	seal.stream.XORKeyStream(res, text)

	return res, nil
}

func (seal *SEALCrypto) Decrypt(text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	seal.stream.XORKeyStream(res, text)

	return res, nil
}
