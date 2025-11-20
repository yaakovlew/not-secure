package seal

import (
	"crypto/cipher"
	"crypto/rc4"
	"encoding/binary"
	"errors"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

var errInvalidKeySize = errors.New("invalid key size for RC4: must be between 5 and 32 bytes")

type RC4Crypto struct {
	key    []byte
	stream cipher.Stream

	readBuff  []byte
	writeBuff []byte

	msgLen      uint32
	encReadBuff []byte

	readPackageIdx  uint32
	writePackageIdx uint32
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

func (rc *RC4Crypto) Encrypt(isOnlyOnePackage bool, text []byte) ([]byte, error) {
	res := make([]byte, len(text))

	rc.stream.XORKeyStream(res, text)

	idBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(idBytes, uint32(len(res)))
	res = append(idBytes, res...)

	rc.writePackageIdx++

	return res, nil
}

func (rc *RC4Crypto) Decrypt(isOnlyOnePackage bool, text []byte) ([]byte, error) {
	rc.readBuff = append(rc.readBuff, text...)

	if isOnlyOnePackage {
		if rc.readPackageIdx == 2 {
			return nil, nil
		}
	}

	if rc.msgLen == 0 {
		if len(rc.readBuff) >= 4 {
			rc.msgLen = binary.BigEndian.Uint32(rc.readBuff[:4])
			rc.readBuff = rc.readBuff[4:]
			rc.readPackageIdx++
		}
	}

	for rc.msgLen <= uint32(len(rc.readBuff)) && rc.msgLen != 0 {
		msg := rc.readBuff[:rc.msgLen]
		rc.readBuff = rc.readBuff[rc.msgLen:]

		origData := make([]byte, len(msg))

		rc.stream.XORKeyStream(origData, msg)

		rc.encReadBuff = append(rc.encReadBuff, origData...)

		if len(rc.readBuff) >= 4 {
			rc.msgLen = binary.BigEndian.Uint32(rc.readBuff[:4])
			rc.readBuff = rc.readBuff[4:]
		} else {
			rc.msgLen = 0
		}
	}

	if len(rc.encReadBuff) > connection.MaxBUFFSize {
		res := rc.encReadBuff[:connection.MaxBUFFSize]

		rc.encReadBuff = rc.encReadBuff[connection.MaxBUFFSize:]

		return res, nil
	} else {
		res := rc.encReadBuff

		rc.encReadBuff = nil

		return res, nil
	}
}

func (rc *RC4Crypto) IsHasToReturnSmth() bool {
	if len(rc.encReadBuff) != 0 {
		return true
	} else {
		return false
	}
}

func (rc *RC4Crypto) GetReadBuff() []byte {
	return rc.readBuff
}

func (rc *RC4Crypto) GetWriteBuff() []byte {
	return rc.writeBuff
}
