package rsa

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

type RSACrypto struct {
	priv *rsa.PrivateKey

	buff      []byte
	writeBuff []byte

	readPackageIdx  uint32
	writePackageIdx uint32
}

func NewRSACrypto(priv *rsa.PrivateKey) *RSACrypto {
	return &RSACrypto{
		priv: priv,
		buff: nil,
	}
}

func (r RSACrypto) InitCrypto() (connection.Encryption, error) {
	return NewRSACrypto(r.priv), nil
}

func (s *RSACrypto) Encrypt(isOnlyOnePackage bool, msg []byte) ([]byte, error) {
	hash := sha512.New()

	var chunkSize = s.priv.PublicKey.N.BitLen()/8 - 2*hash.Size() - 2
	var result []byte
	chunks := s.chunkBy(msg, chunkSize)
	for _, chunk := range chunks {
		if isOnlyOnePackage {
			if s.writePackageIdx > 0 {
				s.writeBuff = append(s.writeBuff, chunk...)
				continue
			}
		}

		var data []byte
		ciphertext, err := rsa.EncryptOAEP(hash, rand.Reader, &s.priv.PublicKey, chunk, nil)
		if err != nil {
			return []byte{}, err
		}
		lenBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(lenBytes, uint32(len(ciphertext)))

		data = append(lenBytes, data...)
		data = append(data, ciphertext...)

		result = append(result, data...)
		s.writePackageIdx++
	}

	return result, nil
}

func (s *RSACrypto) Decrypt(isOnlyOnePackage bool, ciphertext []byte) ([]byte, error) {
	s.buff = append(s.buff, ciphertext...)

	if isOnlyOnePackage {
		if s.readPackageIdx == 2 {
			return nil, nil
		}
	}

	hash := sha512.New()
	var res []byte

	index := 0
	for index < len(s.buff) {
		startData := index
		endData := 4 + index
		chunkLen := binary.BigEndian.Uint32(s.buff[startData:endData])

		if len(s.buff) < endData+int(chunkLen) {
			break
		}

		for _, chnk := range s.chunkBy(s.buff[endData:endData+int(chunkLen)], s.priv.N.BitLen()/8) {
			plaintext, err := rsa.DecryptOAEP(hash, rand.Reader, s.priv, chnk, nil)
			if err != nil {
				return []byte{}, err
			}
			res = append(res, plaintext...)
		}

		index += int(chunkLen) + 4
		s.readPackageIdx++
	}

	s.buff = s.buff[index:]

	return res, nil
}

func (s RSACrypto) chunkBy(items []byte, chunkSize int) (chunks [][]byte) {
	for chunkSize < len(items) {
		items, chunks = items[chunkSize:], append(chunks, items[0:chunkSize:chunkSize])
	}
	return append(chunks, items)
}

func (s *RSACrypto) IsHasToReturnSmth() bool {
	return false
}

func (s *RSACrypto) GetReadBuff() []byte {
	return s.buff
}

func (s *RSACrypto) GetWriteBuff() []byte {
	return s.writeBuff
}
