package aes

import (
	"net/http"
	"testing"

	aes "github.com/yaakovlew/not_secure/crypto/AES"
	client "github.com/yaakovlew/not_secure/http_client"
)

const (
	testKey = "aabbccddaabbccddaabbccddaabbccdd"
	testIV  = "aabbccddaabbccdd"
)

func TestAesClientServer(t *testing.T) {
	testTable := []struct {
		name     string
		data     string
		expected string
	}{
		{
			"OK1",
			"abc",
			"abc hello world",
		},
		{
			"OK2",
			"",
			" hello world",
		},
	}

	go initServer(testKey, testIV)

	for _, test := range testTable {
		t.Run(test.name, func(t *testing.T) {
			aesTCP, err := aes.NewAESCrypto([]byte(testKey), []byte(testIV))
			if err != nil {
				t.Fatalf("init crypto failed: %v", err)
			}

			client := client.NewCryptoClient(http.DefaultClient, aesTCP)

			data, err := request(client, test.data)
			if err != nil {
				t.Fatal(err.Error())
			}

			if data != test.expected {
				t.Errorf("expected %s, got %s", test.expected, string(data))
			}
		})
	}
}

func BenchmarkAesClientServer(b *testing.B) {
	go initServer(testKey, testIV)

	payload := "benchmark payload"
	aesTCP, err := aes.NewAESCrypto([]byte(testKey), []byte(testIV))
	if err != nil {
		b.Fatalf("init crypto failed: %v", err)
	}
	client := client.NewCryptoClient(http.DefaultClient, aesTCP)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := request(client, payload)
		if err != nil {
			b.Fatalf("request failed: %v", err)
		}
	}
}
