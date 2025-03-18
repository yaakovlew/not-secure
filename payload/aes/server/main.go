package main

import (
	"encoding/json"
	"fmt"
	"net/http"

	oes "github.com/yaakovlew/not_secure/symetric_crypto/AES"
)

const (
	key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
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
	server := oes.NewAESServer(initRoutes(), []byte(key))

	server.Start(":8000")
}
