package rsa

import (
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"testing"
)

func TestRSA_EncryptDecrypt(t *testing.T) {
	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	crypto := NewRSACrypto(privkey)

	testTable := []struct {
		name      string
		key       string
		plainText string
		success   bool
	}{
		{
			"OK1",
			"d01525f72812e35b0c40f0fb037804926c015a35ec41d69943374223243d7475",
			"Hello world",
			true,
		},
		{
			"OK2",
			"d01525f72812e35b0c40f0fb037804926c015a35ec41d69943374223243d7475",
			"",
			true,
		},
		{
			"OK3",
			"d01525f72812e35b0c40f0fb037804926c015a35ec41d69943374223243d7475",
			"sdfsdfsdfsdfs sdfsdf sdfsdf",
			true,
		},
	}

	for _, tt := range testTable {
		t.Run(tt.name, func(t *testing.T) {
			enc, err := crypto.Encrypt([]byte(tt.plainText))
			if err != nil && tt.success {
				t.Fatalf("encryption failed: %v", err)
			}

			dec, err := crypto.Decrypt(enc)
			if err != nil && tt.success {
				t.Fatalf("decryption failed: %v", err)
			}

			if !slices.Equal(dec, []byte(tt.plainText)) {
				t.Errorf("expected %q, got %q", tt.plainText, string(dec))
			}
		})
	}
}
