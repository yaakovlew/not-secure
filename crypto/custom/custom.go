package custom

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"github.com/yaakovlew/not-secure/crypto/communication/connection"
)

type Crypto struct {
	encryptions []connection.Encryption
	idx         int

	readBuff        []byte
	writeBuff       []byte
	readPackageIdx  uint32
	writePackageIdx uint32
}

func NewCrypto(encryptions ...connection.Encryption) (*Crypto, error) {
	if len(encryptions) == 0 {
		return nil, fmt.Errorf("no encryptions specified")
	}

	if len(encryptions) > 9 {
		return nil, fmt.Errorf("too many encryptions specified")
	}

	return &Crypto{
		encryptions: encryptions,
		idx:         -1,
	}, nil
}

func (c *Crypto) InitCrypto() (connection.Encryption, error) {
	return NewCrypto(c.encryptions...)
}

func (c *Crypto) Encrypt(isOnlyOnePackage bool, text []byte) ([]byte, error) {
	if len(c.encryptions) == 0 {
		return nil, errors.New("no encryptions available")
	}

	if c.idx != -1 {
		c.writeBuff = append(c.writeBuff, c.encryptions[c.idx].GetWriteBuff()...)
		c.writeBuff = append(c.writeBuff, text...)
	}

	nBig, err := rand.Int(rand.Reader, big.NewInt(int64(len(c.encryptions))))
	if err != nil {
		return nil, err
	}
	c.idx = int(nBig.Int64())

	encrypted, err := c.encryptions[c.idx].Encrypt(true, c.writeBuff)
	if err != nil {
		return nil, err
	}

	result := make([]byte, 1+len(encrypted))
	result[0] = byte(c.idx)
	copy(result[1:], encrypted)
	c.writePackageIdx++

	return result, nil
}

func (c *Crypto) Decrypt(isOnlyOnePackage bool, text []byte) ([]byte, error) {
	if len(text) == 0 {
		return nil, errors.New("empty input")
	}

	if c.idx == -1 {
		c.idx = int(text[0])
		c.readBuff = append(c.readBuff, text...)
	} else {
		c.readBuff = append(c.encryptions[c.idx].GetReadBuff(), c.readBuff...)
		c.readBuff = append(c.readBuff, text...)

		if !c.encryptions[c.idx].IsHasToReturnSmth() {
			c.idx = int(c.readBuff[0])
			c.readBuff = c.readBuff[1:]
		}
	}

	if c.idx < 0 || c.idx >= len(c.encryptions) {
		return nil, errors.New("invalid encryption index")
	}

	return c.encryptions[c.idx].Decrypt(true, c.readBuff)
}

func (c *Crypto) IsHasToReturnSmth() bool {
	if c.idx == -1 {
		return false
	}

	return c.encryptions[c.idx].IsHasToReturnSmth()
}

func (c *Crypto) GetReadBuff() []byte {
	return c.readBuff
}

func (c *Crypto) GetWriteBuff() []byte {
	return c.writeBuff
}
