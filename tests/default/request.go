package defaultServer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

type reqinput struct {
	Data string `json:"data"`
}

func request(client *http.Client, input string) (string, error) {
	reqData := reqinput{
		Data: input,
	}

	jsonBody, err := json.Marshal(reqData)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequest("POST", "http://localhost:8000", bytes.NewBuffer(jsonBody))
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("invalid status code")
	}

	response, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	data := make(map[string]string)
	if err := json.Unmarshal(response, &data); err != nil {
		return "", err
	}

	return data["data"], nil
}
