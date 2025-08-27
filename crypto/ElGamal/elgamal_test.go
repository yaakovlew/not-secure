package elgamal

import (
	"slices"
	"testing"
)

func TestElGamal_EncryptDecrypt(t *testing.T) {
	testTable := []struct {
		name      string
		key       string
		plainText string
		success   bool
	}{
		{
			"OK1",
			"abcd",
			"Hello world",
			true,
		},
		{
			"OK2",
			"abcd",
			"",
			true,
		},
		{
			"OK3",
			"abcd",
			"sdfsdfsdfsdfs sdfsdf sdfsdf",
			true,
		},
	}

	for _, tt := range testTable {
		t.Run(tt.name, func(t *testing.T) {
			priv, err := GenerateKeys(tt.key)
			if err != nil {
				t.Fatalf("GenerateKeys failed: %v", err)
			}

			crypto := NewElGamalCrypto(priv)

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
