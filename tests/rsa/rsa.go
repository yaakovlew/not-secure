package rsa

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"

	rsaTCP "github.com/yaakovlew/not_secure/crypto/RSA"
	server "github.com/yaakovlew/not_secure/http_server"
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

func initServer(key *rsa.PrivateKey) {
	rsaTCP := rsaTCP.NewRSACrypto(key)

	serv := &http.Server{
		Handler: initRoutes(),
		Addr:    ":8000",
	}

	server := server.NewCryptoHTTPServer(serv, rsaTCP)

	server.Start(":8000")
}
