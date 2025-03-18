package aes

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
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

func (aesc *AESCrypto) Encrypt(b, ciphertext []byte) {
	aesc.stream.XORKeyStream(ciphertext, b)
}

func (aesc *AESCrypto) Decrypt(b, ciphertext []byte) {
	aesc.stream.XORKeyStream(b[:len(ciphertext)], ciphertext[:len(ciphertext)])
}
