package rsa

import (
	"net/http"
	"testing"

	rsaTCP2 "github.com/yaakovlew/not_secure/crypto/RSA"
	client "github.com/yaakovlew/not_secure/http_client"
)

func TestRSAClientServer(t *testing.T) {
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
			rsaTCP := rsaTCP2.NewRSACrypto(privKey)

			client := client.NewCryptoClient(http.DefaultClient, rsaTCP)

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

func BenchmarkRSAClientServer(b *testing.B) {
	go initServer(privKey)

	payload := "benchmark payload"
	rsaTcp := rsaTCP2.NewRSACrypto(privKey)
	client := client.NewCryptoClient(http.DefaultClient, rsaTcp)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := request(client, payload)
		if err != nil {
			b.Fatalf("request failed: %v", err)
		}
	}
}
