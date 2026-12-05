package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/VictoriaMetrics/VictoriaLogs/lib/logstorage"
)

// Probes _time:<duration semantics (used by purge() counter probe).
func TestScratchTimeDurationSemantics(t *testing.T) {
	stor := scratchStore(t)

	run := func(q string) int {
		n := 0
		scratchRun(t, stor, q, func(blk *logstorage.DataBlock) { n += blk.RowsCount() })
		return n
	}

	t.Logf("_time:<1m (expect rows older than 1m = 5): %d", run(`_time:<1m`))
	t.Logf("_time:<9m (expect rows older than 9m = 1): %d", run(`_time:<9m`))
	t.Logf("_time:<=9m (expect 10):                            %d", run(`_time:<=9m`))
	huge := fmt.Sprintf("_time:<%ds", time.Now().Unix()-102)
	t.Logf("%s (expect 0 under older-than):                 %d", huge, run(huge))
	t.Logf("_time:>=5m (expect 6):                             %d", run(`_time:>=5m`))
	t.Logf("_time:<0s (expect 10):                             %d", run(`_time:<0s`))
}
