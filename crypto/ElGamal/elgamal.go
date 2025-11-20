package elgamal

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

type PrivateKey struct {
	PublicKey
	X *big.Int
}

type PublicKey struct {
	G, P, Y *big.Int
}

func GenerateKeys(str string) (*PrivateKey, error) {
	p, _ := new(big.Int).SetString(str, 16)

	g := big.NewInt(2)

	x, err := rand.Int(rand.Reader, new(big.Int).Sub(p, big.NewInt(2)))
	if err != nil {
		return nil, err
	}
	x.Add(x, big.NewInt(1))

	y := new(big.Int).Exp(g, x, p)

	return &PrivateKey{
		PublicKey: PublicKey{
			G: g,
			P: p,
			Y: y,
		},
		X: x,
	}, nil
}

type ElGamalCrypto struct {
	priv *PrivateKey

	buff      []byte
	writeBuff []byte

	readPackageIdx  uint32
	writePackageIdx uint32
}

func NewElGamalCrypto(priv *PrivateKey) *ElGamalCrypto {
	return &ElGamalCrypto{
		priv: priv,
		buff: nil,
	}
}

func (e ElGamalCrypto) InitCrypto() (connection.Encryption, error) {
	return NewElGamalCrypto(e.priv), nil
}

func (e *ElGamalCrypto) Encrypt(isOnlyOnePackage bool, msg []byte) ([]byte, error) {
	var result []byte

	blockSize := (e.priv.P.BitLen() - 1) / 8

	for _, chunk := range e.chunkBy(msg, blockSize) {
		if isOnlyOnePackage {
			if e.writePackageIdx > 0 {
				e.writeBuff = append(e.writeBuff, chunk...)
				continue
			}
		}

		m := new(big.Int).SetBytes(chunk)

		k, err := rand.Int(rand.Reader, e.priv.P)
		if err != nil {
			return nil, err
		}

		a := new(big.Int).Exp(e.priv.G, k, e.priv.P)
		s := new(big.Int).Exp(e.priv.Y, k, e.priv.P)
		b := new(big.Int).Mod(new(big.Int).Mul(m, s), e.priv.P)

		aBytes := a.Bytes()
		bBytes := b.Bytes()

		aBytesPadded := make([]byte, (e.priv.P.BitLen()+7)/8)
		bBytesPadded := make([]byte, (e.priv.P.BitLen()+7)/8)

		copy(aBytesPadded[len(aBytesPadded)-len(aBytes):], aBytes)
		copy(bBytesPadded[len(bBytesPadded)-len(bBytes):], bBytes)

		ciphertext := append(aBytesPadded, bBytesPadded...)

		lenBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(lenBytes, uint32(len(ciphertext)))

		data := append(lenBytes, ciphertext...)
		result = append(result, data...)

		e.writePackageIdx++
	}

	return result, nil
}

func (e *ElGamalCrypto) Decrypt(isOnlyOnePackage bool, ciphertext []byte) ([]byte, error) {
	e.buff = append(e.buff, ciphertext...)

	if isOnlyOnePackage {
		if e.readPackageIdx == 2 {
			return nil, nil
		}
	}

	var res []byte

	index := 0
	for index <= len(e.buff) {
		startData := index
		endData := 4 + index
		if len(e.buff) < endData {
			break
		}

		chunkLen := binary.BigEndian.Uint32(e.buff[startData:endData])
		e.readPackageIdx++
		if len(e.buff) < endData+int(chunkLen) {
			break
		}

		encrypted := e.buff[endData : endData+int(chunkLen)]
		halfLen := len(encrypted) / 2
		a := new(big.Int).SetBytes(encrypted[:halfLen])
		b := new(big.Int).SetBytes(encrypted[halfLen:])

		s := new(big.Int).Exp(a, e.priv.X, e.priv.P)
		s.ModInverse(s, e.priv.P)
		m := new(big.Int).Mod(new(big.Int).Mul(b, s), e.priv.P)

		res = append(res, m.Bytes()...)
		index += int(chunkLen) + 4
	}

	e.buff = e.buff[index:]
	return res, nil
}

func (e *ElGamalCrypto) chunkBy(items []byte, chunkSize int) (chunks [][]byte) {
	for chunkSize < len(items) {
		items, chunks = items[chunkSize:], append(chunks, items[0:chunkSize:chunkSize])
	}
	return append(chunks, items)
}

func (e *ElGamalCrypto) IsHasToReturnSmth() bool {
	return false
}

func (e *ElGamalCrypto) GetReadBuff() []byte {
	return e.buff
}

func (e *ElGamalCrypto) GetWriteBuff() []byte {
	return e.writeBuff
}
