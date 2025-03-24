package des

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"encoding/binary"
	"errors"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

const (
	maxBuffSize = 4096
)

var errInvalidKeySize = errors.New("invalid key size for DES: must be 8 bytes")

type DESCrypto struct {
	key   []byte
	block cipher.Block
	iv    []byte

	encReadBuff []byte
	readBuff    []byte

	msgLen uint32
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
		msgLen: 0,
		key:    key,
		block:  block,
		iv:     iv,

		encReadBuff: nil,
		readBuff:    nil,
	}, nil
}

func (dsc *DESCrypto) InitCrypto() (connection.Encryption, error) {
	return NewDESCrypto(dsc.key)
}

func (dsc *DESCrypto) pKCS5Padding(src []byte) []byte {
	padding := des.BlockSize - len(src)%des.BlockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(src, padText...)
}

func (dsc *DESCrypto) pKCS5UnPadding(src []byte) []byte {
	length := len(src)
	unpadding := int(src[length-1])

	return src[:(length - unpadding)]
}

func (dsc *DESCrypto) Encrypt(plainText []byte) ([]byte, error) {
	origData := dsc.pKCS5Padding(plainText)

	blockMode := cipher.NewCBCEncrypter(dsc.block, dsc.iv)

	cryted := make([]byte, len(origData))

	blockMode.CryptBlocks(cryted, origData)

	idBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(idBytes, uint32(len(cryted)))
	cryted = append(idBytes, cryted...)

	return cryted, nil
}

func (dsc *DESCrypto) Decrypt(cipherText []byte) ([]byte, error) {
	dsc.readBuff = append(dsc.readBuff, cipherText...)

	if dsc.msgLen == 0 {
		if len(dsc.readBuff) >= 4 {
			dsc.msgLen = binary.BigEndian.Uint32(dsc.readBuff[:4])
			dsc.readBuff = dsc.readBuff[4:]
		}
	}

	for dsc.msgLen <= uint32(len(dsc.readBuff)) {
		msg := dsc.readBuff[:dsc.msgLen]
		dsc.readBuff = dsc.readBuff[dsc.msgLen:]

		blockMode := cipher.NewCBCDecrypter(dsc.block, dsc.iv)

		origData := make([]byte, len(msg))

		blockMode.CryptBlocks(origData, msg)

		origData = dsc.pKCS5UnPadding(origData)

		dsc.encReadBuff = append(dsc.encReadBuff, origData...)

		if len(dsc.readBuff) >= 4 {
			dsc.msgLen = binary.BigEndian.Uint32(dsc.readBuff[:4])
			dsc.readBuff = dsc.readBuff[4:]
		}
	}

	if len(dsc.encReadBuff) > maxBuffSize {
		res := dsc.encReadBuff[:maxBuffSize]

		dsc.encReadBuff = dsc.encReadBuff[maxBuffSize:]

		return res, nil
	} else {
		res := dsc.encReadBuff

		dsc.encReadBuff = nil

		return res, nil
	}
}

func (dsc *DESCrypto) IsHasToReturnSmth() bool {
	if len(dsc.encReadBuff) != 0 {
		return true
	} else {
		return false
	}
}
