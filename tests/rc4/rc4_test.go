package rc4

import (
	"net/http"
	"testing"

	rc4 "github.com/yaakovlew/not_secure/crypto/RC4"
	client "github.com/yaakovlew/not_secure/http_client"
)

const (
	testKey = "aabbccddaabbccddaabbccdd"
)

func TestRC4ClientServer(t *testing.T) {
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

	go initServer(testKey)

	for _, test := range testTable {
		t.Run(test.name, func(t *testing.T) {
			rc4TCP, err := rc4.NewRC4Crypto([]byte(testKey))
			if err != nil {
				t.Fatalf("init crypto failed: %v", err)
			}

			client := client.NewCryptoClient(http.DefaultClient, rc4TCP)

			data, err := request(client, test.data)
			if err != nil {
				t.Fatal(err.Error())
			}

			if string(data) != test.expected {
				t.Errorf("expected %s, got %s", test.expected, string(data))
			}
		})
	}
}

func BenchmarkRC4ClientServer(b *testing.B) {
	go initServer(testKey)

	payload := "benchmark payload"
	rc4TCP, err := rc4.NewRC4Crypto([]byte(testKey))
	if err != nil {
		b.Fatalf("init crypto failed: %v", err)
	}
	client := client.NewCryptoClient(http.DefaultClient, rc4TCP)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := request(client, payload)
		if err != nil {
			b.Fatalf("request failed: %v", err)
		}
	}
}
