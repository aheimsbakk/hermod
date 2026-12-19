// Package hermod_test: guards that Go sources state intent instead of citing
// task-local finding labels.
//
// Why this exists: audit reports label their findings with short codes, and
// those codes were copied into code comments and test messages across the
// repo. A code means nothing without the report it came from, and two audits
// reused the same labels for different problems — "L-09" annotated a join rate
// limit while naming an unrelated UDP mux issue. Comments now explain intent
// directly; this test keeps it that way.
//
// Scope: Go sources only. Markdown may cite an audit report by path, which is
// a durable record under version control.
package hermod_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// findingTokenPattern matches the shape of a finding label: one to four
// uppercase letters, an optional hyphen, then up to three digits. Four-digit
// references such as RFC numbers fall outside the pattern on purpose.
var findingTokenPattern = regexp.MustCompile(`\b[A-Z]{1,4}-?[0-9]{1,3}\b`)

// findingPhrasePattern matches prose that sends the reader to an audit report
// for the reason instead of stating it.
var findingPhrasePattern = regexp.MustCompile(`(?i)\bsee audit\b`)

// durableTokenAllowList lists uppercase-plus-digit tokens that name standards,
// curves, algorithms, or published test vectors rather than audit findings.
// The RFC 9380 hash-to-curve vectors are named Q0 and Q1, and their
// ciphersuite label reads QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_.
var durableTokenAllowList = map[string]bool{
	"AES-256": true,
	"KEM-768": true,
	"P-256":   true,
	"P-384":   true,
	"P256":    true,
	"Q0":      true,
	"Q1":      true,
	"V01":     true,
	"CS02":    true,
	"SHA-256": true,
	"SHA256":  true,
}

// selfGuardFile is exempt because the allow list above spells out exactly the
// token shapes this test rejects elsewhere.
const selfGuardFile = "shorthand-refs_test.go"

// TestGoSourcesCarryNoTaskLocalFindingIDs walks every Go file in the module and
// fails on any finding-label token outside the allow list, or on any comment
// that defers its reasoning to an audit report.
func TestGoSourcesCarryNoTaskLocalFindingIDs(t *testing.T) {
	root := findModuleRoot(t)

	var offenders []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "dist" || entry.Name() == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}

		relPath, err := filepath.Rel(root, path)
		if err != nil {
			return fmt.Errorf("relative path for %s: %w", path, err)
		}
		relPath = filepath.ToSlash(relPath)
		if relPath == selfGuardFile {
			return nil
		}

		src, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", relPath, err)
		}

		for lineNum, line := range strings.Split(string(src), "\n") {
			seen := map[string]bool{}
			for _, token := range findingTokenPattern.FindAllString(line, -1) {
				if durableTokenAllowList[token] || seen[token] {
					continue
				}
				seen[token] = true
				offenders = append(offenders, fmt.Sprintf("%s:%d: %s", relPath, lineNum+1, token))
			}
			if phrase := findingPhrasePattern.FindString(line); phrase != "" {
				offenders = append(offenders, fmt.Sprintf("%s:%d: %q", relPath, lineNum+1, phrase))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk Go sources: %v", err)
	}

	if len(offenders) > 0 {
		t.Errorf("found %d task-local finding reference(s). State the reason in plain language; "+
			"a durable citation may be added but must not replace it:\n%s",
			len(offenders), strings.Join(offenders, "\n"))
	}
}
