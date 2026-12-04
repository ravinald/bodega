package main

import (
	"bytes"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/server"
)

// memoryHost lays out a /proc/self/cgroup naming one group, that group's
// memory.max holding memoryMax (no file when ""), and a /proc/meminfo.
func memoryHost(t *testing.T, memoryMax, meminfo string) memoryProbe {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "sys/fs/cgroup")
	group := filepath.Join(root, "system.slice/bodega.service")
	if err := os.MkdirAll(group, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := memoryProbe{procSelfCgroup: filepath.Join(dir, "cgroup"), cgroupRoot: root, meminfo: filepath.Join(dir, "meminfo"), runtimeLimit: math.MaxInt64}
	write(p.procSelfCgroup, "0::/system.slice/bodega.service\n")
	if memoryMax != "" {
		write(filepath.Join(group, "memory.max"), memoryMax)
	}
	if meminfo != "" {
		write(p.meminfo, meminfo)
	}
	return p
}

const testMeminfo = "MemTotal:        4005040 kB\nMemFree:          123456 kB\n"

func setting(t *testing.T, raw string) config.MemoryLimitSetting {
	t.Helper()
	s, err := config.ParseMemoryLimit(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// F123 requirement 2: a percentage is of the cgroup's memory.max when it holds
// a number, of MemTotal otherwise, and sets nothing where neither reads;
// GOMEMLIMIT wins and names a memory_limit set beside it as ignored.
func TestResolveMemoryLimit(t *testing.T) {
	const physical = 4005040 * 1024
	for _, tc := range []struct {
		name       string
		memoryMax  string
		meminfo    string
		limit      string
		gomemlimit string
		runtime    int64
		want       server.MemoryLimit
		ignored    bool
	}{
		{name: "cgroup number", memoryMax: "3221225472\n", meminfo: testMeminfo,
			want: server.MemoryLimit{LimitBytes: 3221225472 * 85 / 100, Source: "cgroup", BasisBytes: 3221225472}},
		{name: "cgroup max", memoryMax: "max\n", meminfo: testMeminfo,
			want: server.MemoryLimit{LimitBytes: physical * 85 / 100, Source: "physical", BasisBytes: physical}},
		{name: "no cgroup file", meminfo: testMeminfo, limit: "50%",
			want: server.MemoryLimit{LimitBytes: physical / 2, Source: "physical", BasisBytes: physical}},
		{name: "nothing readable", limit: "85%",
			want: server.MemoryLimit{Source: "none"}},
		{name: "size", memoryMax: "3221225472\n", meminfo: testMeminfo, limit: "1536MiB",
			want: server.MemoryLimit{LimitBytes: 1536 << 20, Source: "config"}},
		{name: "off", memoryMax: "3221225472\n", meminfo: testMeminfo, limit: "off",
			want: server.MemoryLimit{Source: "none"}},
		{name: "GOMEMLIMIT beside memory_limit", memoryMax: "3221225472\n", meminfo: testMeminfo, limit: "2GiB", gomemlimit: "1GiB", runtime: 1 << 30,
			want: server.MemoryLimit{LimitBytes: 1 << 30, Source: "env"}, ignored: true},
		{name: "GOMEMLIMIT alone", memoryMax: "3221225472\n", meminfo: testMeminfo, gomemlimit: "1GiB", runtime: 1 << 30,
			want: server.MemoryLimit{LimitBytes: 1 << 30, Source: "env"}},
		{name: "GOMEMLIMIT off", meminfo: testMeminfo, gomemlimit: "off", runtime: math.MaxInt64,
			want: server.MemoryLimit{Source: "env"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := memoryHost(t, tc.memoryMax, tc.meminfo)
			p.gomemlimit = tc.gomemlimit
			if tc.runtime != 0 {
				p.runtimeLimit = tc.runtime
			}
			got, ignored := resolveMemoryLimit(setting(t, tc.limit), p)
			if got != tc.want || ignored != tc.ignored {
				t.Errorf("resolved %+v ignored=%v; want %+v ignored=%v", got, ignored, tc.want, tc.ignored)
			}
		})
	}
}

// F123 requirements 2 and 3: serve logs one Info line naming the limit, its
// source and its basis, and one Warn when GOMEMLIMIT makes memory_limit moot.
// Both cases leave the test process's own limit alone.
func TestApplyMemoryLimitLogs(t *testing.T) {
	for _, tc := range []struct {
		limit, gomemlimit string
		info, warn        []string
	}{
		{limit: "off", info: []string{"level=INFO", "source=none", "limit_bytes=0", "basis_bytes=0"}},
		{limit: "2GiB", gomemlimit: "1GiB", info: []string{"level=INFO", "source=env"},
			warn: []string{"level=WARN", "memory_limit=2GiB", "GOMEMLIMIT=1GiB", "ignored"}},
	} {
		t.Setenv("GOMEMLIMIT", tc.gomemlimit)
		before := debug.SetMemoryLimit(-1)
		var buf bytes.Buffer
		lim := applyMemoryLimit(&config.Config{MemoryLimit: tc.limit}, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
		if after := debug.SetMemoryLimit(-1); after != before {
			debug.SetMemoryLimit(before)
			t.Fatalf("memory_limit %q with GOMEMLIMIT %q changed the runtime limit from %d to %d", tc.limit, tc.gomemlimit, before, after)
		}
		var infos, warns []string
		for line := range strings.Lines(buf.String()) {
			switch {
			case strings.Contains(line, "level=INFO"):
				infos = append(infos, line)
			case strings.Contains(line, "level=WARN"):
				warns = append(warns, line)
			}
		}
		if len(infos) != 1 {
			t.Fatalf("memory_limit %q: %d Info lines, want 1:\n%s", tc.limit, len(infos), buf.String())
		}
		for _, want := range tc.info {
			if !strings.Contains(infos[0], want) {
				t.Errorf("memory_limit %q: Info line %q does not carry %q", tc.limit, infos[0], want)
			}
		}
		if len(warns) != min(len(tc.warn), 1) {
			t.Fatalf("memory_limit %q: %d Warn lines, want %d:\n%s", tc.limit, len(warns), min(len(tc.warn), 1), buf.String())
		}
		for _, want := range tc.warn {
			if !strings.Contains(warns[0], want) {
				t.Errorf("memory_limit %q: Warn line %q does not carry %q", tc.limit, warns[0], want)
			}
		}
		if lim.Source != map[string]string{"off": "none", "2GiB": "env"}[tc.limit] {
			t.Errorf("memory_limit %q: source %q", tc.limit, lim.Source)
		}
	}
}
