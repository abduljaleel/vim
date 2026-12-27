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

func TestBadFindingsDoNotHideGoodOnes(t *testing.T) {
	report := writeReport(t, `{
	  "generator": "mythos/2",
	  "findings": [
	    {"id": "GONE", "target": {"path": "upstream/deleted.go"}},
	    {"id": "NO-TARGET", "target": {}},
	    {"target": {"path": "upstream/parse.go"}},
	    {"id": "BAD-SWHID", "target": {"swhid": "nonsense"}},
	    {"id": "BAD-TYPE", "severity": 7, "target": {"path": "upstream/parse.go"}},
	    {"id": "GOOD", "severity": "high", "cwe": "CWE-787",
	     "target": {"path": "upstream/parse.go", "line": 50}},
	    {"id": "GOOD", "target": {"path": "upstream/parse.go"}}
	  ]
	}`)

	for _, command := range []string{"ingest", "query"} {
		stdout, stderr, code := runCLI(t, command, report, demoCorpus)
		if code != exitPartial {
			t.Errorf("%s: want exit %d for a partly processed report, got %d", command, exitPartial, code)
		}
		wantContains(t, stdout, "GOOD")
		wantContains(t, stderr,
			"Skipped 6 of 7 findings",
			"GONE: reading target upstream/deleted.go",
			"NO-TARGET: target needs a swhid or a path",
			"finding 3: no id",
			"BAD-SWHID: invalid SWHID",
			"BAD-TYPE: ",
			"GOOD: duplicate vulnerability ID",
			`ignored unknown field "generator"`,
			`GOOD: ignored unknown field "cwe"`,
			`GOOD: ignored unknown field "target.line"`,
		)
	}
}

func TestExitStatus(t *testing.T) {
	cases := []struct {
		name, report string
		want         int
	}{
		{"unknown fields only", `{"x": 1, "findings": [{"id": "A", "cwe": 1, "target": {"path": "upstream/parse.go"}}]}`, 0},
		{"some skipped", `{"findings": [{"id": "A", "target": {"path": "upstream/parse.go"}}, {"id": "B", "target": {"path": "no"}}]}`, exitPartial},
		{"all skipped", `{"findings": [{"id": "B", "target": {"path": "no"}}]}`, 1},
		{"not JSON", `nope`, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, code := runCLI(t, "query", writeReport(t, tc.report), demoCorpus)
			if code != tc.want {
				t.Errorf("want exit %d, got %d: %s", tc.want, code, stderr)
			}
		})
	}
}

func TestQueryForASkippedFindingSaysWhy(t *testing.T) {
	report := writeReport(t, `{"findings": [
	  {"id": "A", "target": {"path": "upstream/parse.go"}}, {"id": "B", "target": {"path": "no"}}]}`)

	_, stderr, code := runCLI(t, "query", report, demoCorpus, "B")
	if code != 1 {
		t.Errorf("want exit 1, got %d", code)
	}
	wantContains(t, stderr, "B: reading target no")

	if _, _, code := runCLI(t, "query", report, demoCorpus, "A"); code != exitPartial {
		t.Errorf("want exit %d, got %d", exitPartial, code)
	}
}

func TestFindingKeepsItsPURL(t *testing.T) {
	// The demo target is already in the corpus when the report is attached.
	stdout, _, _ := runCLI(t, "query", demoReport, demoCorpus)
	wantContains(t, stdout, "Origin pURL:  pkg:github/upstream/libparse@v1.2.0")

	// Two packages can ship the same bytes; each finding keeps its own.
	report := writeReport(t, `{"findings": [
	  {"id": "A", "target": {"purl": "pkg:npm/one@1", "path": "upstream/parse.go"}},
	  {"id": "B", "target": {"purl": "pkg:npm/two@2", "swhid": "77c681eaa2443a5cfb5592173c2d01dda9c8c420"}},
	  {"id": "C", "target": {"purl": "not a purl", "path": "upstream/parse.go"}}]}`)
	for id, want := range map[string]string{"A": "pkg:npm/one@1", "B": "pkg:npm/two@2"} {
		stdout, _, _ := runCLI(t, "query", report, demoCorpus, id)
		wantContains(t, stdout, "Origin pURL:  "+want)
	}

	// A bad pURL costs the label, not the finding.
	stdout, stderr, code := runCLI(t, "query", report, demoCorpus, "C")
	if code != 0 {
		t.Errorf("want exit 0, got %d", code)
	}
	wantContains(t, stdout, "verbatim-fork/parse.go")
	wantContains(t, stderr, "C: ignored target.purl")
}

func TestSmallVulnerableFileSaysSimilarityWasNotChecked(t *testing.T) {
	corpus := writeFiles(t, map[string]string{
		"a/x.c": "int f(){return 1;}\n",
		"b/x.c": "int f(){return 2;}\n",
	})
	report := writeReport(t, `{"findings": [{"id": "S", "target": {"path": "a/x.c"}}]}`)

	for _, args := range [][]string{
		{"query", report, corpus},
		{"ingest", report, corpus},
		{"lineage", corpus, filepath.Join(corpus, "a", "x.c")},
	} {
		stdout, _, code := runCLI(t, args...)
		if code != 0 {
			t.Errorf("%s: exit %d", args[0], code)
		}
		wantContains(t, stdout, "NOT CHECKED")
		for _, misleading := range []string{"(none)", "0 related units", "No related units"} {
			if strings.Contains(stdout, misleading) {
				t.Errorf("%s: output still says %q:\n%s", args[0], misleading, stdout)
			}
		}
	}
}

func TestFilesTooSmallToCompareAreCounted(t *testing.T) {
	corpus := writeFiles(t, map[string]string{
		"lib/parse.go": demoSource(t, "upstream/parse.go"),
		"b/x.c":        "int f(){return 2;}\n",
		"c/x.c":        "int f(){return 2;}\n",
	})
	report := writeReport(t, `{"findings": [{"id": "S", "target": {"path": "lib/parse.go"}}]}`)

	const note = "2 files in the corpus were not compared"
	for _, args := range [][]string{
		{"query", report, corpus},
		{"ingest", report, corpus},
		{"lineage", corpus, filepath.Join(corpus, "lib", "parse.go")},
	} {
		stdout, _, _ := runCLI(t, args...)
		wantContains(t, stdout, note)
	}

	stdout, _, _ := runCLI(t, "query", demoReport, demoCorpus)
	if strings.Contains(stdout, "not compared") || strings.Contains(stdout, "NOT CHECKED") {
		t.Errorf("every demo file can be compared, but the output has a caveat:\n%s", stdout)
	}
}

func TestSWHIDAbsentFromCorpusSaysSimilarityWasNotChecked(t *testing.T) {
	report := writeReport(t, `{"findings": [
	  {"id": "S", "target": {"swhid": "swh:1:cnt:0000000000000000000000000000000000000000"}}]}`)

	for _, args := range [][]string{
		{"query", report, demoCorpus},
		{"query", report, demoCorpus, "S"},
		{"ingest", report, demoCorpus},
	} {
		stdout, _, code := runCLI(t, args...)
		if code != 0 {
			t.Errorf("%v: exit %d", args, code)
		}
		wantContains(t, stdout, "no identical copy", "NOT CHECKED")
	}
}
