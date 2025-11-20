package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

type AESCrypto struct {
	key    []byte
	iv     []byte
	stream cipher.Stream

	readBuff []byte

	msgLen      uint32
	encReadBuff []byte

	readPackageIdx  uint32
	writePackageIdx uint32
}

func NewAESCrypto(key []byte, iv []byte) (*AESCrypto, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	stream := cipher.NewCTR(block, iv)

	return &AESCrypto{
		key:    key,
		iv:     iv,
		stream: stream,
	}, nil
}

func (aesc *AESCrypto) InitCrypto() (connection.Encryption, error) {
	return NewAESCrypto(aesc.key, aesc.iv)
}

func (aesc *AESCrypto) Encrypt(isOnlyOnePackage bool, text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	aesc.stream.XORKeyStream(res, text)

	idBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(idBytes, uint32(len(res)))
	res = append(idBytes, res...)
	aesc.writePackageIdx++

	return res, nil
}

func (aesc *AESCrypto) Decrypt(isOnlyOnePackage bool, text []byte) ([]byte, error) {
	aesc.readBuff = append(aesc.readBuff, text...)

	if isOnlyOnePackage {
		if aesc.readPackageIdx == 2 {
			return nil, nil
		}
	}

	if aesc.msgLen == 0 {
		if len(aesc.readBuff) >= 4 {
			aesc.msgLen = binary.BigEndian.Uint32(aesc.readBuff[:4])
			aesc.readBuff = aesc.readBuff[4:]

			aesc.readPackageIdx++
		}
	}

	for aesc.msgLen <= uint32(len(aesc.readBuff)) && aesc.msgLen != 0 {
		msg := aesc.readBuff[:aesc.msgLen]
		aesc.readBuff = aesc.readBuff[aesc.msgLen:]

		origData := make([]byte, len(msg))

		aesc.stream.XORKeyStream(origData, msg)

		aesc.encReadBuff = append(aesc.encReadBuff, origData...)

		if len(aesc.readBuff) >= 4 {
			aesc.msgLen = binary.BigEndian.Uint32(aesc.readBuff[:4])
			aesc.readBuff = aesc.readBuff[4:]
		} else {
			aesc.msgLen = 0
		}
	}

	if len(aesc.encReadBuff) > connection.MaxBUFFSize {
		res := aesc.encReadBuff[:connection.MaxBUFFSize]

		aesc.encReadBuff = aesc.encReadBuff[connection.MaxBUFFSize:]

		return res, nil
	} else {
		res := aesc.encReadBuff

		aesc.encReadBuff = nil

		return res, nil
	}
}

func (aesc *AESCrypto) IsHasToReturnSmth() bool {
	if len(aesc.encReadBuff) != 0 {
		return true
	} else {
		return false
	}
}

func (aesc *AESCrypto) GetReadBuff() []byte {
	return aesc.readBuff
}

func (aesc *AESCrypto) GetWriteBuff() []byte {
	return aesc.encReadBuff
}
