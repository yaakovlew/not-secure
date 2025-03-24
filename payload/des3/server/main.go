package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	des3 "github.com/yaakovlew/not_secure/crypto/DES3"
	server "github.com/yaakovlew/not_secure/http_server"
)

const (
	key = "aabbccddaabbccddaabbccdd"
	iv  = "aabbccddaabbccddaabbccdd"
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
	des3TCP, err := des3.NewTripleDESCrypto([]byte(key), []byte(iv))
	if err != nil {
		log.Fatal(err)
	}

	serv := &http.Server{
		Handler: initRoutes(),
		Addr:    ":8000",
	}

	server := server.NewCryptoHTTPServer(serv, des3TCP)

	server.Start(":8000")
}
