package des3

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"fmt"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

var errInvalidKeySize = errors.New("invalid key size for 3DES: must be 24 bytes")

type TripleDESCrypto struct {
	key   []byte
	block cipher.Block
	iv    []byte
}

func NewTripleDESCrypto(key []byte) (*TripleDESCrypto, error) {
	if len(key) != 24 {
		return nil, errInvalidKeySize
	}

	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, des.BlockSize)

	return &TripleDESCrypto{
		key:   key,
		block: block,
		iv:    iv,
	}, nil
}

func (tdsc *TripleDESCrypto) InitCrypto() (connection.Encryption, error) {
	return NewTripleDESCrypto(tdsc.key)
}

func (tdsc *TripleDESCrypto) pad(src []byte) []byte {
	padding := des.BlockSize - len(src)%des.BlockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(src, padText...)
}

func (tdsc *TripleDESCrypto) unpad(src []byte) ([]byte, error) {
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

func (tdsc *TripleDESCrypto) Encrypt(b []byte) ([]byte, error) {
	paddedData := tdsc.pad(b)
	ciphertext := make([]byte, len(paddedData))

	mode := cipher.NewCBCEncrypter(tdsc.block, tdsc.iv)
	mode.CryptBlocks(ciphertext, paddedData)

	return ciphertext, nil
}

func (tdsc *TripleDESCrypto) Decrypt(ciphertext []byte) ([]byte, error) {
	b := make([]byte, len(ciphertext))

	mode := cipher.NewCBCDecrypter(tdsc.block, tdsc.iv)
	mode.CryptBlocks(b, ciphertext)

	return tdsc.unpad(b)
}

func (tdsc *TripleDESCrypto) IsHasToReturnSmth() bool {
	return false
}
