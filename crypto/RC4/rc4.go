package seal

import (
	"crypto/cipher"
	"crypto/rc4"
	"errors"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

var errInvalidKeySize = errors.New("invalid key size for RC4: must be between 5 and 32 bytes")

type RC4Crypto struct {
	key    []byte
	stream cipher.Stream
}

func NewRC4Crypto(key []byte) (*RC4Crypto, error) {
	if len(key) < 5 || len(key) > 32 {
		return nil, errInvalidKeySize
	}

	stream, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return &RC4Crypto{
		key:    key,
		stream: stream,
	}, nil
}

func (rc *RC4Crypto) InitCrypto() (connection.Encryption, error) {
	return NewRC4Crypto(rc.key)
}

func (rc *RC4Crypto) Encrypt(text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	rc.stream.XORKeyStream(res, text)

	return res, nil
}

func (rc *RC4Crypto) Decrypt(text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	rc.stream.XORKeyStream(res, text)

	return res, nil
}

func (rc *RC4Crypto) IsHasToReturnSmth() bool {
	return false
}
