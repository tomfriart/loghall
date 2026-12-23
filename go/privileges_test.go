package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestRunAsUser(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		name     string
		euid     int
		getenv   func(string) string
		uid, gid int
		drop     bool
		wantErr  bool
	}{
		{"root drops to Unraid nobody:users by default", 0, env(), 99, 100, true, false},
		{"root drops to PUID/PGID", 0, env("PUID", "1000", "PGID", "1001"), 1000, 1001, true, false},
		{"PUID 0 keeps root", 0, env("PUID", "0", "PGID", "0"), 0, 0, false, false},
		{"started as a user: nothing to do", 99, env("PUID", "1000"), 0, 0, false, false},
		{"bad PUID is an error", 0, env("PUID", "nobody"), 0, 0, false, true},
		{"negative PGID is an error", 0, env("PGID", "-5"), 0, 0, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			uid, gid, drop, err := runAsUser(c.euid, c.getenv)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error %v", err, c.wantErr)
			}
			if c.wantErr {
				return
			}
			if drop != c.drop || (drop && (uid != c.uid || gid != c.gid)) {
				t.Fatalf("got uid=%d gid=%d drop=%v, want uid=%d gid=%d drop=%v",
					uid, gid, drop, c.uid, c.gid, c.drop)
			}
		})
	}
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (chown)")
	}
}

func owners(t *testing.T, root string) map[string][2]uint32 {
	t.Helper()
	got := map[string][2]uint32{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		got[p] = [2]uint32{st.Uid, st.Gid}
		return nil
	})
	return got
}

// A data folder Docker created (root-owned), or one restored from a backup
// as root, must end up wholly owned by the user loghall runs as.
func TestOwnTreeGivesEverythingToRunUser(t *testing.T) {
	needRoot(t)
	root := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(filepath.Join(root, "logstorage", "partitions", "20261209"), 0o755)
	os.WriteFile(filepath.Join(root, "meta.db"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "logstorage", "partitions", "20261209", "part"), []byte("x"), 0o644)
	os.Symlink("meta.db", filepath.Join(root, "link"))
	// one entry already right, the rest root-owned
	os.Chown(filepath.Join(root, "meta.db"), 99, 100)

	if err := ownTree(root, 99, 100); err != nil {
		t.Fatal(err)
	}
	for p, o := range owners(t, root) {
		if o != [2]uint32{99, 100} {
			t.Errorf("%s owned by %d:%d, want 99:100", p, o[0], o[1])
		}
	}
}

func TestOwnTreeCreatesMissingDir(t *testing.T) {
	needRoot(t)
	root := filepath.Join(t.TempDir(), "new", "data")
	if err := ownTree(root, 99, 100); err != nil {
		t.Fatal(err)
	}
	if o := owners(t, root)[root]; o != [2]uint32{99, 100} {
		t.Fatalf("created dir owned by %d:%d, want 99:100", o[0], o[1])
	}
}

// dropPrivileges runs in a child process: after it the process must have
// the target ids and no root rights left.
func TestDropPrivileges(t *testing.T) {
	if os.Getenv("LOGHALL_DROP_CHILD") == "1" {
		if err := dropPrivileges(99, 100); err != nil {
			os.Stdout.WriteString("drop error: " + err.Error())
			os.Exit(1)
		}
		groups, _ := os.Getgroups()
		write := "ALLOWED"
		if _, err := os.OpenFile(os.Getenv("LOGHALL_ROOT_FILE"), os.O_WRONLY, 0); err != nil {
			write = "denied"
		}
		fmt.Printf("%d %d %d %d groups=%v rootwrite=%s",
			os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid(), groups, write)
		os.Exit(0)
	}
	needRoot(t)
	rootFile := filepath.Join(t.TempDir(), "root-only")
	os.WriteFile(rootFile, nil, 0o600)
	os.Chmod(filepath.Dir(rootFile), 0o755)

	cmd := exec.Command(os.Args[0], "-test.run=^TestDropPrivileges$")
	cmd.Env = append(os.Environ(), "LOGHALL_DROP_CHILD=1", "LOGHALL_ROOT_FILE="+rootFile)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v: %s %s", err, out, stderr.String())
	}
	if got, want := string(out), "99 99 100 100 groups=[100] rootwrite=denied"; got != want {
		t.Fatalf("after drop: %q, want %q", got, want)
	}
}

// BACKUP_DIR can be a folder shared with other apps: only loghall's own
// backups (and a new or empty folder) may change hands.
func TestBackupFolderKeepsOtherFilesOwners(t *testing.T) {
	needRoot(t)
	shared := t.TempDir()
	os.Chown(shared, 1234, 1234)
	mine := filepath.Join(shared, "1790771923", "logstorage")
	theirs := filepath.Join(shared, "photos")
	for _, d := range []string{mine, theirs} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(theirs, "1.jpg"), nil, 0o644)
	os.Chown(filepath.Join(theirs, "1.jpg"), 1234, 1234)
	if err := ownBackupDir(shared, 99, 100); err != nil {
		t.Fatal(err)
	}
	for p, o := range owners(t, shared) {
		want := [2]uint32{99, 100}
		switch p {
		case shared, filepath.Join(theirs, "1.jpg"):
			want = [2]uint32{1234, 1234}
		case theirs:
			want = [2]uint32{0, 0}
		}
		if o != want {
			t.Errorf("%s owned by %v, want %v", p, o, want)
		}
	}
}

func TestNewBackupFolderIsGivenToRunUser(t *testing.T) {
	needRoot(t)
	empty, missing := t.TempDir(), filepath.Join(t.TempDir(), "a", "backups")
	for _, d := range []string{empty, missing} {
		if err := ownBackupDir(d, 99, 100); err != nil {
			t.Fatal(err)
		}
		if o := owners(t, d)[d]; o != [2]uint32{99, 100} {
			t.Errorf("%s owned by %v, want 99:100", d, o)
		}
	}
}

func TestOwnTreeFollowsASymlinkedDataDir(t *testing.T) {
	needRoot(t)
	real := filepath.Join(t.TempDir(), "real")
	os.MkdirAll(real, 0o755)
	os.WriteFile(filepath.Join(real, "meta.db"), nil, 0o644)
	link := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := ownTree(link, 99, 100); err != nil {
		t.Fatal(err)
	}
	for p, o := range owners(t, real) {
		if o != [2]uint32{99, 100} {
			t.Errorf("%s owned by %v, want 99:100", p, o)
		}
	}
}

// Groups added with docker --group-add give access to shared folders and
// must survive the switch; root's own group must not.
func TestAddedGroupsAreKept(t *testing.T) {
	if got := fmt.Sprint(runGroups(100, []int{0, 100, 281, 5000})); got != "[100 281 5000]" {
		t.Fatalf("groups = %s, want [100 281 5000]", got)
	}
}
