// Package hermod_test: guards that script paths referenced by automation files
// resolve to real, executable files on disk.
//
// Why this exists: the kebab-case rename of the scripts/ tools left
// .github/workflows/release.yml calling scripts/build_release.sh. GitHub
// Actions failed on the v1.2.3 tag push with "No such file or directory",
// because nothing in the test suite read the workflow text.
package hermod_test

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// scriptRefPattern matches repo-relative "scripts/<name>.sh" references.
var scriptRefPattern = regexp.MustCompile(`scripts/[A-Za-z0-9._-]+\.sh`)

// automationRefFiles are files whose script references are executed by tooling
// (CI runners, agent workflow) instead of read only by humans, so a stale name
// breaks an automated step rather than a paragraph.
var automationRefFiles = []string{
	".github/workflows/release.yml",
	"AGENTS.md",
	".opencode/agents/vibe.md",
}

// TestAutomationScriptRefsResolve fails when an automation file names a script
// that does not exist or is not marked executable.
func TestAutomationScriptRefsResolve(t *testing.T) {
	root := findModuleRoot(t)

	for _, refFile := range automationRefFiles {
		refPath := filepath.Join(root, filepath.FromSlash(refFile))
		content, err := os.ReadFile(refPath)
		if err != nil {
			t.Errorf("automation file %s is missing or unreadable: %v", refFile, err)
			continue
		}

		checked := map[string]bool{}
		for _, ref := range scriptRefPattern.FindAllString(string(content), -1) {
			if checked[ref] {
				continue
			}
			checked[ref] = true

			info, err := os.Stat(filepath.Join(root, filepath.FromSlash(ref)))
			if err != nil {
				t.Errorf("%s references %s, which is not on disk", refFile, ref)
				continue
			}
			if info.IsDir() {
				t.Errorf("%s references %s, which is a directory", refFile, ref)
				continue
			}
			if info.Mode().Perm()&0o111 == 0 {
				t.Errorf("%s references %s, which is not executable (chmod +x needed)", refFile, ref)
			}
		}
	}
}
