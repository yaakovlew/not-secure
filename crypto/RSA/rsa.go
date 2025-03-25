package rsa

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

type RSACrypto struct {
	priv *rsa.PrivateKey
	buf  []byte
}

func NewRSACrypto(priv *rsa.PrivateKey) *RSACrypto {
	return &RSACrypto{
		priv: priv,
		buf:  nil,
	}
}

func (r RSACrypto) InitCrypto() (connection.Encryption, error) {
	return NewRSACrypto(r.priv), nil
}

func (s *RSACrypto) Encrypt(msg []byte) ([]byte, error) {
	hash := crypto.SHA512.New()

	var chunkSize = s.priv.PublicKey.N.BitLen()/8 - 2*hash.Size() - 2
	var result []byte
	chunks := s.chunkBy(msg, chunkSize)
	for _, chunk := range chunks {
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
	}

	return result, nil
}

func (s *RSACrypto) Decrypt(ciphertext []byte) ([]byte, error) {
	hash := crypto.SHA512.New()
	var res []byte

	s.buf = append(s.buf, ciphertext...)

	index := 0
	for index < len(s.buf) {
		startData := index
		endData := 4 + index
		chunkLen := binary.BigEndian.Uint32(s.buf[startData:endData])

		if len(s.buf) < endData+int(chunkLen) {
			break
		}

		for _, chnk := range s.chunkBy(s.buf[endData:endData+int(chunkLen)], s.priv.N.BitLen()/8) {
			plaintext, err := rsa.DecryptOAEP(hash, rand.Reader, s.priv, chnk, nil)
			if err != nil {
				return []byte{}, err
			}
			res = append(res, plaintext...)
		}

		index += int(chunkLen) + 4
	}

	s.buf = s.buf[index:]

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
