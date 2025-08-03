package defaultServer

import (
	"net/http"
	"testing"
)

func BenchmarkDefaultClientServer(b *testing.B) {
	go initServer()

	payload := "benchmark payload"
	client := &http.Client{}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := request(client, payload)
		if err != nil {
			b.Fatalf("request failed: %v", err)
		}
	}
}
