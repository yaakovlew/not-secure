package des3

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"encoding/binary"
	"fmt"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

var (
	errInvalidKeySize = fmt.Errorf("invalid key size for 3DES: must be 24 bytes")
	errInvalidIVSize  = fmt.Errorf("invalid initialization vector size for 3DES: must be equal block size")
)

const (
	tripleDesKeyLen = 24
)

type TripleDESCrypto struct {
	key   []byte
	block cipher.Block
	iv    []byte

	encReadBuff []byte
	readBuff    []byte

	msgLen uint32

	readPackageIdx  uint32
	writePackageIdx uint32
}

func NewTripleDESCrypto(key []byte, iv []byte) (*TripleDESCrypto, error) {
	if len(key) != tripleDesKeyLen {
		return nil, errInvalidKeySize
	}

	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}

	if len(iv) != block.BlockSize() {
		return nil, errInvalidIVSize
	}

	return &TripleDESCrypto{
		key:   key,
		block: block,
		iv:    iv,
	}, nil
}

func (tdsc *TripleDESCrypto) InitCrypto() (connection.Encryption, error) {
	return NewTripleDESCrypto(tdsc.key, tdsc.iv)
}

func (tdsc *TripleDESCrypto) pKCS5Padding(src []byte) []byte {
	padding := des.BlockSize - len(src)%des.BlockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(src, padText...)
}

func (tdsc *TripleDESCrypto) pKCS5UnPadding(src []byte) []byte {
	length := len(src)
	unpadding := int(src[length-1])

	return src[:(length - unpadding)]
}
func (tdsc *TripleDESCrypto) Encrypt(isOnlyOnePackage bool, plainText []byte) ([]byte, error) {
	origData := tdsc.pKCS5Padding(plainText)

	blockMode := cipher.NewCBCEncrypter(tdsc.block, tdsc.iv)

	cryted := make([]byte, len(origData))

	blockMode.CryptBlocks(cryted, origData)

	idBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(idBytes, uint32(len(cryted)))
	cryted = append(idBytes, cryted...)
	tdsc.writePackageIdx++

	return cryted, nil
}

func (tdsc *TripleDESCrypto) Decrypt(isOnlyOnePackage bool, cipherText []byte) ([]byte, error) {
	tdsc.readBuff = append(tdsc.readBuff, cipherText...)

	if isOnlyOnePackage {
		if tdsc.readPackageIdx == 2 {
			return nil, nil
		}
	}

	if tdsc.msgLen == 0 {
		if len(tdsc.readBuff) >= 4 {
			tdsc.msgLen = binary.BigEndian.Uint32(tdsc.readBuff[:4])
			tdsc.readBuff = tdsc.readBuff[4:]
			tdsc.readPackageIdx++
		}
	}

	for tdsc.msgLen <= uint32(len(tdsc.readBuff)) && tdsc.msgLen != 0 {
		msg := tdsc.readBuff[:tdsc.msgLen]
		tdsc.readBuff = tdsc.readBuff[tdsc.msgLen:]

		blockMode := cipher.NewCBCDecrypter(tdsc.block, tdsc.iv)

		origData := make([]byte, len(msg))

		blockMode.CryptBlocks(origData, msg)

		origData = tdsc.pKCS5UnPadding(origData)

		tdsc.encReadBuff = append(tdsc.encReadBuff, origData...)

		if len(tdsc.readBuff) >= 4 {
			tdsc.msgLen = binary.BigEndian.Uint32(tdsc.readBuff[:4])
			tdsc.readBuff = tdsc.readBuff[4:]
		} else {
			tdsc.msgLen = 0
		}
	}

	if len(tdsc.encReadBuff) > connection.MaxBUFFSize {
		res := tdsc.encReadBuff[:connection.MaxBUFFSize]

		tdsc.encReadBuff = tdsc.encReadBuff[connection.MaxBUFFSize:]

		return res, nil
	} else {
		res := tdsc.encReadBuff

		tdsc.encReadBuff = nil

		return res, nil
	}
}

func (tdsc *TripleDESCrypto) IsHasToReturnSmth() bool {
	if len(tdsc.encReadBuff) != 0 {
		return true
	} else {
		return false
	}
}

func (tdsc *TripleDESCrypto) GetReadBuff() []byte {
	return tdsc.readBuff
}

func (tdsc *TripleDESCrypto) GetWriteBuff() []byte {
	return tdsc.encReadBuff
}
