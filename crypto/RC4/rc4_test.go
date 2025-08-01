package seal

import (
	"fmt"
	"slices"
	"testing"
)

func TestRC4Crypto_Encrypt(t *testing.T) {
	testTable := []struct {
		name      string
		key       string
		plainText string
		expected  []byte
		success   bool
	}{
		{
			"OK1",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"Hello world",
			[]byte{88, 217, 244, 114, 45, 249, 242, 36, 92, 1, 201},
			true,
		},
		{
			"OK2",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"Hello world",
			[]byte{21, 235, 178, 57, 97, 165, 18, 251, 134, 202, 79},
			true,
		},
		{
			"BAD1",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"Hello world",
			[]byte{119, 196, 66, 118, 181, 131, 75, 80, 122, 33, 113},
			false,
		},
		{
			"BAD2",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"Hello world",
			[]byte{151, 236, 74, 179, 233, 118, 224, 102, 57, 251, 50},
			false,
		},
	}

	for _, tt := range testTable {
		t.Run(tt.name, func(t *testing.T) {
			key := []byte(tt.key)

			cryptor, err := NewRC4Crypto(key)
			if err != nil {
				t.Fatalf("NewRC4Crypto failed: %v", err)
			}

			enc, err := cryptor.Encrypt([]byte(tt.plainText))
			if err != nil {
				t.Errorf("encryption failed: %v", err)
			}

			if !slices.Equal(enc, tt.expected) && tt.success {
				fmt.Println(enc)
				t.Errorf("expected %s, got %s", tt.expected, enc)
			}
		})
	}
}

func TestRC4Crypto_Decrypt(t *testing.T) {
	testTable := []struct {
		name      string
		key       string
		plainText []byte
		expected  string
		success   bool
	}{
		{
			"OK1",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			[]byte{88, 217, 244, 114, 45, 249, 242, 36, 92, 1, 201},
			"Hello world",
			true,
		},
		{
			"OK2",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			[]byte{21, 235, 178, 57, 97, 165, 18, 251, 134, 202, 79},
			"Hello world",
			true,
		},
		{
			"BAD1",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			[]byte{119, 196, 66, 118, 181, 131, 75, 80, 122, 33, 113},
			"Hello world",
			false,
		},
		{
			"BAD2",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			[]byte{151, 236, 74, 179, 233, 118, 224, 102, 57, 251, 50},
			"Hello world",
			false,
		},
	}

	for _, tt := range testTable {
		t.Run(tt.name, func(t *testing.T) {
			key := []byte(tt.key)

			cryptor, err := NewRC4Crypto(key)
			if err != nil {
				t.Fatalf("NewRC4Crypto failed: %v", err)
			}

			enc, err := cryptor.Decrypt([]byte(tt.plainText))
			if err != nil {
				t.Errorf("decryption failed: %v", err)
			}

			if !slices.Equal(enc, []byte(tt.expected)) && tt.success {
				t.Errorf("expected %s, got %s", tt.expected, enc)
			}
		})
	}
}
