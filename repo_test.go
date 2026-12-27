// Package vim_test checks that the Makefile and docs only refer to things that
// exist in this repository.
package vim_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readFile(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func runMake(t *testing.T, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	out, err := exec.Command("make", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("make %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestMakeBuildProducesAWorkingCLI(t *testing.T) {
	bin := t.TempDir()
	runMake(t, "build", "BIN="+bin)
	if out, err := exec.Command(filepath.Join(bin, "vim-cli"), "version").CombinedOutput(); err != nil {
		t.Fatalf("built vim-cli does not run: %v\n%s", err, out)
	}
}

func TestMakeTargetsReferToExistingPaths(t *testing.T) {
	makefile := readFile(t, "Makefile")
	phony := regexp.MustCompile(`(?m)^\.PHONY: (.*)$`).FindStringSubmatch(makefile)
	if phony == nil {
		t.Fatal("no .PHONY line in the Makefile")
	}
	declared := make(map[string]bool)
	for _, target := range strings.Fields(phony[1]) {
		declared[target] = true
	}
	for _, rule := range regexp.MustCompile(`(?m)^([a-z-]+):`).FindAllStringSubmatch(makefile, -1) {
		if !declared[rule[1]] {
			t.Errorf("target %s is not listed in .PHONY", rule[1])
		}
	}

	paths := regexp.MustCompile(`(?:\s\./|\bcd |\s-f )([\w./-]+)`)
	for target := range declared {
		// -n prints the commands without running them; it fails for a target
		// that has no rule.
		for _, match := range paths.FindAllStringSubmatch(runMake(t, "-n", target), -1) {
			path := strings.TrimSuffix(match[1], "...")
			if _, err := os.Stat(filepath.Join(".", path)); err != nil {
				t.Errorf("make %s refers to a missing path: %s", target, match[1])
			}
		}
	}
}

func TestDocLinksExist(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)#]+)(?:#[^)]*)?\)`)
	for _, doc := range []string{"README.md", "CONTRIBUTING.md", "GOVERNANCE.md", "SECURITY.md"} {
		for _, match := range link.FindAllStringSubmatch(readFile(t, doc), -1) {
			if strings.Contains(match[1], ":") {
				continue // external link
			}
			if _, err := os.Stat(match[1]); err != nil {
				t.Errorf("%s links to a missing path: %s", doc, match[1])
			}
		}
	}
}

// TestSiteExamplesWork runs the vim-cli commands shown on the landing page and
// checks that each line of output shown there is what the CLI prints.
func TestSiteExamplesWork(t *testing.T) {
	page := readFile(t, "website/index.html")
	var block string
	for _, pre := range regexp.MustCompile(`(?s)<pre .*?</pre>`).FindAllString(page, -1) {
		if strings.Contains(pre, "./bin/vim-cli") {
			block = pre
		}
	}
	text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(block, "")
	text = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">").Replace(text)

	bin := t.TempDir()
	runMake(t, "build", "BIN="+bin)

	var output string
	commands := 0
	for _, line := range strings.Split(text, "\n") {
		if command, ok := strings.CutPrefix(line, "./bin/vim-cli "); ok {
			var args []string
			for _, arg := range strings.Fields(command) {
				args = append(args, strings.Trim(arg, "'"))
			}
			out, err := exec.Command(filepath.Join(bin, "vim-cli"), args...).CombinedOutput()
			if err != nil {
				t.Errorf("%s: %v\n%s", line, err, out)
			}
			output = strings.Join(strings.Fields(string(out)), " ")
			commands++
			continue
		}
		shown := strings.TrimSuffix(strings.Join(strings.Fields(line), " "), "...")
		if commands > 0 && shown != "" && !strings.HasPrefix(shown, "#") && !strings.Contains(output, shown) {
			t.Errorf("the site shows output the CLI does not print: %q", line)
		}
	}
	if commands == 0 {
		t.Error("found no vim-cli commands on the site")
	}
}
