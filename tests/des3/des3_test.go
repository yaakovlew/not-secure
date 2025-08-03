package des3

import (
	"net/http"
	"testing"

	des3 "github.com/yaakovlew/not_secure/crypto/DES3"
	client "github.com/yaakovlew/not_secure/http_client"
	"github.com/yaakovlew/not_secure/tests/request"
)

const (
	testKey = "aabbccddaabbccddaabbccdd"
	testIV  = "aabbccdd"
)

func TestDes3ClientServer(t *testing.T) {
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
			des3TCP, err := des3.NewTripleDESCrypto([]byte(testKey), []byte(testIV))
			if err != nil {
				t.Fatalf("init crypto failed: %v", err)
			}

			client := client.NewCryptoClient(http.DefaultClient, des3TCP)

			data, err := request.Do(client, test.data)
			if err != nil {
				t.Fatal(err.Error())
			}

			if string(data) != test.expected {
				t.Errorf("expected %s, got %s", test.expected, string(data))
			}
		})
	}
}

func BenchmarkDes3ClientServer(b *testing.B) {
	go initServer(testKey, testIV)

	payload := "benchmark payload"
	desTCP, err := des3.NewTripleDESCrypto([]byte(testKey), []byte(testIV))
	if err != nil {
		b.Fatalf("init crypto failed: %v", err)
	}

	client := client.NewCryptoClient(http.DefaultClient, desTCP)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		_, err := request.Do(client, payload)
		if err != nil {
			b.Fatalf("request failed: %v", err)
		}
	}
}
