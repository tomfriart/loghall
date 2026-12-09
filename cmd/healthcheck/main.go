package main

// healthcheck exits 0 while loghall reports healthy: /api/health answers
// 503 when storage writes fail or the disk is almost full.

import (
	"net/http"
	"os"
	"time"
)

func main() {
	port := os.Getenv("HTTP_PORT")
	if port == "" {
		port = "8080"
	}
	c := &http.Client{Timeout: 4 * time.Second}
	r, err := c.Get("http://localhost:" + port + "/api/health")
	if err != nil {
		os.Exit(1)
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		os.Exit(1)
	}
}
