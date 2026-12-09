package main

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestSettingsSaveWhileIngestingIsRaceFree must pass under -race: saving
// the allowlist/retention while listeners check senders used to replace a
// slice and a sync.Map that ingest goroutines were reading.
func TestSettingsSaveWhileIngestingIsRaceFree(t *testing.T) {
	db := testDB(t)
	api := &APIServer{db: db, broadcaster: db.broadcaster, forwarder: NewForwarder(nil)}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					db.ipAllowed("192.168.1.20")
					db.ipAllowed("203.0.113.5")
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		body := `{"allow_cidrs":"192.168.1.0/24","retention_days":30}`
		if i%2 == 1 {
			body = `{"allow_cidrs":"10.0.0.0/8, 192.168.0.0/16","retention_days":31}`
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("POST", "/api/settings", strings.NewReader(body)))
		if w.Code != 200 {
			t.Fatalf("settings: %d %s", w.Code, w.Body.String())
		}
	}
	close(stop)
	wg.Wait()
}
