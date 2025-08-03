package elgamal

import (
	"net/http"
	"testing"

	elgamal "github.com/yaakovlew/not_secure/crypto/ElGamal"
	client "github.com/yaakovlew/not_secure/http_client"
)

func TestElgamalClientServer(t *testing.T) {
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

	go initServer(privKey)

	for _, test := range testTable {
		t.Run(test.name, func(t *testing.T) {
			elgamalTCP := elgamal.NewElGamalCrypto(privKey)

			client := client.NewCryptoClient(http.DefaultClient, elgamalTCP)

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

func BenchmarkElgamalClientServer(b *testing.B) {
	go initServer(privKey)

	payload := "benchmark payload"
	elgamalTCP := elgamal.NewElGamalCrypto(privKey)
	client := client.NewCryptoClient(http.DefaultClient, elgamalTCP)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := request(client, payload)
		if err != nil {
			b.Fatalf("request failed: %v", err)
		}
	}
}
