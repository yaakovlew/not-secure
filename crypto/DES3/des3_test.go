package des3

import (
	"crypto/des"
	"slices"
	"testing"
)

func TestDES3Crypto_Encrypt(t *testing.T) {
	testTable := []struct {
		name      string
		key       string
		plainText string
		expected  []byte
		success   bool
	}{
		{
			"OK1",
			"aaaaaaaaaaaaaaaaaaaaaaaa",
			"Hello world",
			[]byte{0, 0, 0, 16, 126, 29, 89, 197, 180, 210, 47, 239, 152, 113, 77, 43, 58, 68, 223, 27},
			true,
		},
		{
			"OK2",
			"bbbbbbbbbbbbbbbbbbbbbbbb",
			"Hello world",
			[]byte{0, 0, 0, 16, 56, 136, 179, 130, 197, 84, 175, 63, 56, 122, 70, 128, 50, 138, 148, 109}, true,
		},
		{
			"BAD1",
			"aaaaaaaaaaaaaaaaaaaaaaaa",
			"Hello world",
			[]byte{1, 0, 0, 16, 70, 11, 145, 81, 117, 85, 71, 179, 43, 59, 60, 227, 218, 228, 175, 148},
			false,
		},
		{
			"BAD2",
			"bbbbbbbbbbbbbbbbbbbbbbbb",
			"Hello world",
			[]byte{2, 0, 0, 16, 188, 124, 69, 132, 20, 76, 206, 127, 156, 190, 48, 36, 161, 49, 108, 122},
			false,
		},
	}

	for _, tt := range testTable {
		t.Run(tt.name, func(t *testing.T) {
			key := []byte(tt.key)

			cryptor, err := NewTripleDESCrypto(key, make([]byte, des.BlockSize))
			if err != nil {
				t.Fatalf("NewDES3Crypto failed: %v", err)
			}

			enc, err := cryptor.Encrypt([]byte(tt.plainText))
			if err != nil {
				t.Errorf("encryption failed: %v", err)
			}

			if !slices.Equal(enc, tt.expected) && tt.success {
				t.Errorf("expected %s, got %s", tt.expected, enc)
			}
		})
	}
}

func TestDESCrypto_Decrypt(t *testing.T) {
	testTable := []struct {
		name      string
		key       string
		plainText []byte
		expected  string
		success   bool
	}{
		{
			"OK1",
			"aaaaaaaaaaaaaaaaaaaaaaaa",
			[]byte{0, 0, 0, 16, 126, 29, 89, 197, 180, 210, 47, 239, 152, 113, 77, 43, 58, 68, 223, 27},
			"Hello world",
			true,
		},
		{
			"OK2",
			"bbbbbbbbbbbbbbbbbbbbbbbb",
			[]byte{0, 0, 0, 16, 56, 136, 179, 130, 197, 84, 175, 63, 56, 122, 70, 128, 50, 138, 148, 109},
			"Hello world",
			true,
		},
		{
			"BAD1",
			"aaaaaaaaaaaaaaaaaaaaaaaa",
			[]byte{1, 0, 0, 16, 70, 11, 145, 81, 117, 85, 71, 179, 43, 59, 60, 227, 218, 228, 175, 148},
			"Hello world",
			false,
		},
		{
			"BAD2",
			"bbbbbbbbbbbbbbbbbbbbbbbb",
			[]byte{2, 0, 0, 16, 188, 124, 69, 132, 20, 76, 206, 127, 156, 190, 48, 36, 161, 49, 108, 122},
			"Hello world",
			false,
		},
	}

	for _, tt := range testTable {
		t.Run(tt.name, func(t *testing.T) {
			key := []byte(tt.key)

			cryptor, err := NewTripleDESCrypto(key, make([]byte, des.BlockSize))
			if err != nil {
				t.Fatalf("NewDES3Crypto failed: %v", err)
			}

			enc, err := cryptor.Decrypt(tt.plainText)
			if err != nil {
				t.Errorf("encryption failed: %v", err)
			}

			if !slices.Equal(enc, []byte(tt.expected)) && tt.success {
				t.Errorf("expected %s, got %s", tt.expected, enc)
			}
		})
	}
}
