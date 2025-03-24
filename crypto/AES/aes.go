package aes

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

type AESCrypto struct {
	key    []byte
	stream cipher.Stream
}

func NewAESCrypto(key []byte) (*AESCrypto, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	stream := cipher.NewCTR(block, make([]byte, block.BlockSize()))

	return &AESCrypto{
		key:    key,
		stream: stream,
	}, nil
}

func (aesc *AESCrypto) InitCrypto() (connection.Encryption, error) {
	return NewAESCrypto(aesc.key)
}

func (aesc *AESCrypto) Encrypt(text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	aesc.stream.XORKeyStream(res, text)

	return res, nil
}

func (aesc *AESCrypto) Decrypt(text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	aesc.stream.XORKeyStream(res, text)

	return res, nil
}

func (aesc *AESCrypto) IsHasToReturnSmth() bool {
	return false
}
