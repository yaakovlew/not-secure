package rsa

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"

	"github.com/yaakovlew/not_secure/crypto/communication/connection"
)

type RSAEncryptor struct {
	priv *rsa.PrivateKey
	pub  *rsa.PublicKey
	buf  []byte
}

func NewRSAEncryptor(priv *rsa.PrivateKey, pub *rsa.PublicKey) *RSAEncryptor {
	return &RSAEncryptor{
		priv: priv,
		pub:  pub,
	}
}

func (r *RSAEncryptor) InitCrypto() (connection.Encryption, error) {
	return NewRSAEncryptor(r.priv, r.pub), nil
}

func (s *RSAEncryptor) Encrypt(msg []byte) ([]byte, error) {
	hash := crypto.SHA512.New()

	var chunkSize = s.pub.N.BitLen()/8 - 2*hash.Size() - 2
	var result []byte
	chunks := s.chunkBy(msg, chunkSize)
	for _, chunk := range chunks {
		var data []byte
		ciphertext, err := rsa.EncryptOAEP(hash, rand.Reader, s.pub, chunk, nil)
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

func (s *RSAEncryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	hash := crypto.SHA512.New()
	var res []byte
	var notEncrypted []byte

	index := 0
	for index < len(ciphertext) {
		startData := index
		endData := 4 + index
		chunkLen := binary.BigEndian.Uint32(ciphertext[startData:endData])

		if len(ciphertext) < index+4+int(chunkLen) {
			notEncrypted = ciphertext[startData:]
			break
		}

		for _, chnk := range s.chunkBy(ciphertext[index+4:index+4+int(chunkLen)], s.priv.N.BitLen()/8) {
			plaintext, err := rsa.DecryptOAEP(hash, rand.Reader, s.priv, chnk, nil)
			if err != nil {
				return []byte{}, err
			}
			res = append(res, plaintext...)
		}

		index += int(chunkLen) + 4
	}

	s.buf = append(s.buf, notEncrypted...)

	return res, nil
}

func (s *RSAEncryptor) chunkBy(items []byte, chunkSize int) (chunks [][]byte) {
	for chunkSize < len(items) {
		items, chunks = items[chunkSize:], append(chunks, items[0:chunkSize:chunkSize])
	}
	return append(chunks, items)
}

func (s *RSAEncryptor) IsHasToReturnSmth() bool {
	return false
}
