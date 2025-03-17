package aes

import (
	"crypto/aes"
	"crypto/cipher"
)

func initNewAESStream(key []byte) (cipher.Stream, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewCTR(block, make([]byte, block.BlockSize())), nil
}
