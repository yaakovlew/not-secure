package main

import (
	"encoding/json"
	"fmt"
	"github.com/yaakovlew/not-secure/crypto/custom"
	"log"
	"net/http"

	aes "github.com/yaakovlew/not-secure/crypto/AES"
	server "github.com/yaakovlew/not-secure/http_server"
)

const (
	key = "aabbccddaabbccddaabbccddaabbccdd"
	iv  = "aabbccddaabbccdd"
)

func helloWorldHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Invalid request method", http.StatusMethodNotAllowed)
		return
	}

	defer r.Body.Close()

	var input struct {
		Data string `json:"data" binding:"required"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "Invalid input", http.StatusBadRequest)
		return
	}

	respOut := struct {
		Data string `json:"data"`
	}{
		Data: fmt.Sprintf("%s hello world", input.Data),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if err := json.NewEncoder(w).Encode(respOut); err != nil {
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
	}
}

func initRoutes() http.Handler {
	router := http.NewServeMux()

	router.HandleFunc("/", helloWorldHandler)

	return router
}

func main() {
	aesTCP, err := aes.NewAESCrypto([]byte(key), []byte(iv))
	if err != nil {
		log.Fatal(err)
	}

	custom, err := custom.NewCrypto(aesTCP)
	if err != nil {
		log.Fatal(err)
	}

	serv := &http.Server{
		Handler: initRoutes(),
		Addr:    ":8000",
	}

	server := server.NewCryptoHTTPServer(serv, custom)

	server.Start(":8000")
}
