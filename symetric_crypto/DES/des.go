package des

import (
	"crypto/cipher"
	"crypto/des"
	"errors"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

type DESCrypto struct {
	key   []byte
	block cipher.Block
	iv    []byte
}

func NewDESCrypto(key []byte) (*DESCrypto, error) {
	if len(key) != des.BlockSize {
		return nil, errInvalidKeySize
	}

	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, des.BlockSize)

	return &DESCrypto{
		key:   key,
		block: block,
		iv:    iv,
	}, nil
}

func (dsc *DESCrypto) InitCrypto() (connection.Encryption, error) {
	return NewDESCrypto(dsc.key)
}

func (dsc *DESCrypto) Encrypt(b []byte) ([]byte, error) {
	ciphertext := make([]byte, len(b))

	mode := cipher.NewCBCEncrypter(dsc.block, dsc.iv)
	mode.CryptBlocks(ciphertext, b)

	return ciphertext, nil
}

func (dsc *DESCrypto) Decrypt(ciphertext []byte) ([]byte, error) {
	b := make([]byte, len(ciphertext))

	mode := cipher.NewCBCDecrypter(dsc.block, dsc.iv)
	mode.CryptBlocks(b, ciphertext)

	return b, nil
}

var errInvalidKeySize = errors.New("invalid key size for DES: must be 8 bytes")
