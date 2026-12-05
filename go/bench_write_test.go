package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// BenchmarkStoragePutRows measures the production write path in batches of
// 1024 rows (the size writeBatch aims for), including a flush every batch.
// This bounds the pipeline's sustained ingestion throughput from below.
func BenchmarkStoragePutRows(b *testing.B) {
	stor := logstorage.MustOpenStorage(b.TempDir(), &logstorage.StorageConfig{
		Retention: 100 * 365 * 24 * time.Hour, FlushInterval: time.Second,
	})
	defer stor.MustClose()
	tid, err := logstorage.ParseTenantID("0:0")
	if err != nil {
		b.Fatal(err)
	}
	const batch = 1024
	b.SetBytes(batch) // rows per op
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lr := logstorage.GetLogRows(logStreamFields, nil, nil, nil, "")
		for j := 0; j < batch; j++ {
			fields := []logstorage.Field{
				{Name: "host", Value: fmt.Sprintf("host-%d", j%8)},
				{Name: "app", Value: "nginx"},
				{Name: "_msg", Value: "GET /index.html 200 ok upstream=10.0.0.1 duration=12ms"},
				{Name: "severity", Value: "6"},
				{Name: "facility", Value: "1"},
				{Name: "ts", Value: time.Now().UTC().Format(time.RFC3339)},
				{Name: "id", Value: fmt.Sprintf("%d", i*batch+j)},
				{Name: "received_at", Value: "1700000000.123"},
			}
			lr.MustAdd(tid, time.Now().UnixNano(), fields, len(logStreamFields))
		}
		stor.MustAddRows(lr)
		logstorage.PutLogRows(lr)
		stor.DebugFlush()
	}
}
