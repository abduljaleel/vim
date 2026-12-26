package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The tests run the real CLI: the test binary re-executes itself as vim-cli.
const runAsCLI = "VIM_CLI_TEST_MAIN"

const (
	demoReport = "../../examples/mythos/findings.json"
	demoCorpus = "../../examples/mythos/corpus"
)

func TestMain(m *testing.M) {
	if os.Getenv(runAsCLI) == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), runAsCLI+"=1")
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("running vim-cli: %v", err)
		}
		exitCode = exit.ExitCode()
	}
	return out.String(), errOut.String(), exitCode
}

// writeFiles creates files under a new temporary directory and returns it.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeReport(t *testing.T, report string) string {
	t.Helper()
	return filepath.Join(writeFiles(t, map[string]string{"report.json": report}), "report.json")
}

// demoSource returns a file from the demo corpus, large enough for TLSH.
func demoSource(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(demoCorpus, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func wantContains(t *testing.T, output string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(output, want) {
			t.Errorf("output is missing %q:\n%s", want, output)
		}
	}
}

func TestScanSkipsVersionControlDirectories(t *testing.T) {
	corpus := writeFiles(t, map[string]string{
		"lib/a.c":                   "int a;\n",
		"lib/.git/config":           "[core]\n",
		"lib/.git/objects/ab/cdef0": "object\n",
		"lib/.hg/store/data":        "data\n",
		"lib/.svn/entries":          "12\n",
		"lib/.github/ci.yml":        "name: CI\n",
		"lib/git/b.c":               "int b;\n",
	})
	report := writeReport(t, `{"findings": [{"id": "V", "target": {"path": "lib/a.c"}}]}`)

	stdout, stderr, code := runCLI(t, "ingest", report, corpus)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// a.c, b.c and ci.yml: only version-control internals are left out.
	wantContains(t, stdout, "Occurrences (observed copies): 3")
}
