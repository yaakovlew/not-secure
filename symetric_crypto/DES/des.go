package des

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"fmt"

	"github.com/yaakovlew/not_secure/symetric_crypto/communication/connection"
)

var errInvalidKeySize = errors.New("invalid key size for DES: must be 8 bytes")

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

func (dsc *DESCrypto) pad(src []byte) []byte {
	padding := des.BlockSize - len(src)%des.BlockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(src, padText...)
}

func (dsc *DESCrypto) unpad(src []byte) ([]byte, error) {
	length := len(src)
	if length == 0 {
		return nil, fmt.Errorf("input data is empty")
	}

	padding := int(src[length-1])
	if padding > length || padding > des.BlockSize {
		return nil, fmt.Errorf("invalid padding size")
	}

	return src[:length-padding], nil
}

func (dsc *DESCrypto) Encrypt(b []byte) ([]byte, error) {
	paddedData := dsc.pad(b)
	ciphertext := make([]byte, len(paddedData))

	mode := cipher.NewCBCEncrypter(dsc.block, dsc.iv)
	mode.CryptBlocks(ciphertext, paddedData)

	return ciphertext, nil
}

func (dsc *DESCrypto) Decrypt(ciphertext []byte) ([]byte, error) {
	b := make([]byte, len(ciphertext))

	mode := cipher.NewCBCDecrypter(dsc.block, dsc.iv)
	mode.CryptBlocks(b, ciphertext)

	return dsc.unpad(b)
}
