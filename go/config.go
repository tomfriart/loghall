package main

import (
	"log"
	"os"
	"strconv"
	"strings"
)

// ── config ──

type config struct {
	Bind          string
	UDPPort       int
	TCPPort       int
	HTTPPort      int
	DataDir       string
	RetentionDays int
	UIUser        string
	UIPassword    string // empty: no login (UI_LOGIN=off)
	MaxQueueBytes int64  // ingest queue budget in bytes
	BackupDir     string // where backups go (default <DataDir>/backups)
	MinFreeDisk   int64  // storing pauses below this much free disk space
}

func envStr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return d
}

// envOn reads an on/off switch. Invalid values fall back to d.
func envOn(k string, d bool) bool {
	v := os.Getenv(k)
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return d
	case "on", "true", "yes", "1":
		return true
	case "off", "false", "no", "0":
		return false
	}
	log.Printf("%s=%q is not on or off, using %s", k, v, map[bool]string{true: "on", false: "off"}[d])
	return d
}

// envBytes reads a byte size: a plain number or one with a KB/MB/GB or
// KiB/MiB/GiB suffix (e.g. "256MiB"). Invalid values fall back to d.
func envBytes(k string, d int64) int64 {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return d
	}
	if n, err := parseBytes(v); err == nil && n > 0 {
		return n
	}
	log.Printf("%s=%q is not a valid size, using %d", k, v, d)
	return d
}

func parseBytes(v string) (int64, error) {
	units := []struct {
		suffix string
		mult   int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"B", 1}}
	mult := int64(1)
	for _, u := range units {
		if strings.HasSuffix(v, u.suffix) {
			v, mult = strings.TrimSpace(strings.TrimSuffix(v, u.suffix)), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, err
	}
	return n * mult, nil
}

// defaultUIPassword is used when UI_PASSWORD is unset: only UI_LOGIN=off
// opens the UI without a login. main() warns at startup in both cases.
const defaultUIPassword = "ChangeMe"

// defaultQueueBytes bounds the memory held by accepted-but-unwritten
// messages; beyond it new messages are dropped (and counted).
const defaultQueueBytes = 128 << 20

// defaultMinFreeDisk is kept free on the data volume: storing pauses below
// it, and the server reports unhealthy.
const defaultMinFreeDisk = 512 << 20

func loadConfig() config {
	cfg := config{
		Bind:          envStr("BIND_ADDRESS", "0.0.0.0"),
		UDPPort:       envInt("SYSLOG_UDP_PORT", 5514),
		TCPPort:       envInt("SYSLOG_TCP_PORT", 5514),
		HTTPPort:      envInt("HTTP_PORT", 8080),
		DataDir:       envStr("DATA_DIR", "./data"),
		RetentionDays: envInt("RETENTION_DAYS", 30),
		UIUser:        envStr("UI_USER", "admin"),
		UIPassword:    envStr("UI_PASSWORD", defaultUIPassword),
		MaxQueueBytes: envBytes("QUEUE_MAX_BYTES", defaultQueueBytes),
		BackupDir:     os.Getenv("BACKUP_DIR"),
		// less than 64 MiB would not cover what is being written at any moment
		MinFreeDisk: max(envBytes("MIN_FREE_DISK", defaultMinFreeDisk), 64<<20),
	}
	if !envOn("UI_LOGIN", true) {
		cfg.UIPassword = ""
	}
	return cfg
}
