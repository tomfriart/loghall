package main

import (
	"net/http"
	"os"
)

func main() {
	r, err := http.Get("http://localhost:8080/api/health")
	if err != nil || r.StatusCode != 200 {
		os.Exit(1)
	}
	r.Body.Close()
}
