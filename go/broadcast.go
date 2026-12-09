package main

import (
	"encoding/json"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ── broadcaster ──
//
// Two kinds of live data:
//   - events (alerts, …): Publish → every Subscribe() channel, unchanged.
//   - log rows: PublishBatch("log", rows) → the log hub. Every streamTick
//     the hub sends each /api/stream client a "counts" event (all rows, by
//     severity band, for the pulse), a "logs" event with the newest
//     streamMaxRows rows matching the client's filter, and a "skip" event
//     with the number of matching rows left out. Clients with the same
//     filter share one encoding, so a flood is encoded once per tick, not
//     once per writer batch and browser.

const (
	streamTick    = 100 * time.Millisecond
	streamMaxRows = 500   // rows per client per tick; the rest are counted as skipped
	hubMaxPending = 20000 // rows held between ticks; older ones are only counted
)

type Broadcaster struct {
	mu   sync.RWMutex
	subs map[chan bcastMsg]struct{}

	hubMu   sync.Mutex
	rows    []logEntry // published since the last tick, oldest first
	over    int        // rows dropped from rows (hubMaxPending) since the last tick
	counts  [3]int     // all rows since the last tick, by sevBand
	clients map[*streamClient]struct{}
	ticking bool
}

func NewBroadcaster() *Broadcaster {
	return &Broadcaster{subs: make(map[chan bcastMsg]struct{}), clients: make(map[*streamClient]struct{})}
}

type bcastMsg struct {
	Kind string      `json:"kind"`
	Data interface{} `json:"data"`
}

func (b *Broadcaster) Subscribe() chan bcastMsg {
	ch := make(chan bcastMsg, 2000)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *Broadcaster) Unsubscribe(ch chan bcastMsg) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
	close(ch)
}

func (b *Broadcaster) Publish(kind string, data interface{}) {
	b.mu.RLock()
	for ch := range b.subs {
		select {
		case ch <- bcastMsg{Kind: kind, Data: data}:
		default:
		}
	}
	b.mu.RUnlock()
}

// PublishBatch hands stored log rows to the live view ("log"); any other
// kind is published as a plain event.
func (b *Broadcaster) PublishBatch(kind string, items []logEntry) {
	if len(items) == 0 {
		return
	}
	if kind != "log" {
		b.Publish(kind, items)
		return
	}
	b.hubMu.Lock()
	defer b.hubMu.Unlock()
	if len(b.clients) == 0 {
		return // nobody is watching
	}
	for i := range items {
		b.counts[sevBand(items[i].Severity)]++
	}
	b.rows = append(b.rows, items...)
	if n := len(b.rows) - hubMaxPending; n > 0 {
		b.over += n
		b.rows = b.rows[n:]
	}
}

// ── live log stream clients ──

type sseOut struct {
	name string
	data []byte
}

type streamClient struct {
	f      streamFilter
	ch     chan []sseOut
	missed atomic.Int64 // matching rows lost because the client fell behind
}

// addClient registers a live log viewer; the hub ticks while any exist.
func (b *Broadcaster) addClient(f streamFilter) *streamClient {
	c := &streamClient{f: f, ch: make(chan []sseOut, 16)}
	b.hubMu.Lock()
	b.clients[c] = struct{}{}
	if !b.ticking {
		b.ticking = true
		go b.tickLoop()
	}
	b.hubMu.Unlock()
	return c
}

func (b *Broadcaster) removeClient(c *streamClient) {
	b.hubMu.Lock()
	delete(b.clients, c)
	b.hubMu.Unlock()
}

func (b *Broadcaster) tickLoop() {
	t := time.NewTicker(streamTick)
	defer t.Stop()
	for range t.C {
		b.hubMu.Lock()
		if len(b.clients) == 0 {
			b.ticking = false
			b.rows, b.over, b.counts = nil, 0, [3]int{}
			b.hubMu.Unlock()
			return
		}
		b.hubMu.Unlock()
		b.flush()
	}
}

// flush sends one tick's rows to every client.
func (b *Broadcaster) flush() {
	b.hubMu.Lock()
	rows, over, counts := b.rows, b.over, b.counts
	b.rows, b.over, b.counts = nil, 0, [3]int{}
	clients := make([]*streamClient, 0, len(b.clients))
	for c := range b.clients {
		clients = append(clients, c)
	}
	b.hubMu.Unlock()
	if len(rows) == 0 && over == 0 {
		return
	}

	countsData, _ := json.Marshal(counts)
	type encoded struct {
		evs     []sseOut
		matched int
	}
	byFilter := map[streamFilter]encoded{}
	for _, c := range clients {
		enc, ok := byFilter[c.f]
		if !ok {
			match := make([]*logEntry, 0, min(len(rows), streamMaxRows))
			skip, n := 0, 0
			if c.f.all() {
				skip = over
			}
			for i := range rows {
				if c.f.match(&rows[i]) {
					match = append(match, &rows[i])
					n++
				}
			}
			if len(match) > streamMaxRows { // keep the newest
				skip += len(match) - streamMaxRows
				match = match[len(match)-streamMaxRows:]
			}
			enc = encoded{evs: []sseOut{{"counts", countsData}}, matched: n}
			if len(match) > 0 {
				data, err := json.Marshal(match)
				if err != nil {
					log.Printf("stream: encode rows: %v", err)
				} else {
					enc.evs = append(enc.evs, sseOut{"logs", data})
				}
			}
			if skip > 0 {
				enc.evs = append(enc.evs, sseOut{"skip", []byte(strconv.Itoa(skip))})
			}
			byFilter[c.f] = enc
		}
		select {
		case c.ch <- enc.evs:
		default:
			c.missed.Add(int64(enc.matched)) // client too slow: report as skipped
		}
	}
}

// streamFilter is the live view's filter, the same as /api/logs takes:
// host, app (exact), severity (comma list), facility, q (substring,
// case-insensitive). It is comparable, so equal filters share an encoding.
type streamFilter struct {
	host, app string
	q         string // lower case
	sevMask   uint8  // bit n set: severity n shown
	facility  int    // -1: any
}

func parseStreamFilter(v url.Values) streamFilter {
	f := streamFilter{host: v.Get("host"), app: v.Get("app"),
		q: strings.ToLower(v.Get("q")), sevMask: 0xFF, facility: -1}
	if s := v.Get("severity"); s != "" {
		var m uint8
		for _, part := range strings.Split(s, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && n >= 0 && n <= 7 {
				m |= 1 << n
			}
		}
		if m != 0 {
			f.sevMask = m
		}
	}
	if n, err := strconv.Atoi(v.Get("facility")); err == nil {
		f.facility = n
	}
	return f
}

func (f streamFilter) all() bool {
	return f.host == "" && f.app == "" && f.q == "" && f.sevMask == 0xFF && f.facility < 0
}

func (f streamFilter) match(e *logEntry) bool {
	if e.Severity < 0 || e.Severity > 7 || f.sevMask&(1<<e.Severity) == 0 {
		return false
	}
	if f.facility >= 0 && e.Facility != f.facility {
		return false
	}
	if f.host != "" && e.Host != f.host {
		return false
	}
	if f.app != "" && e.App != f.app {
		return false
	}
	return f.q == "" || strings.Contains(strings.ToLower(e.Message), f.q)
}
