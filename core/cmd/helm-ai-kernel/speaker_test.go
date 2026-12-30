package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// HELM is another product. What a person reads in the hook, the console, setup
// and the example wallet speaks as the Kernel.
func TestTheKernelSpeaksUnderItsOwnName(t *testing.T) {
	const root = "../../../"
	// These stay: the whole name of the program, its variables, and three texts
	// that something compares. The console finds a refusal in an agent's history by
	// its words, and setup finds its own hook by the command and the entry it wrote.
	stays := regexp.MustCompile(`HELM AI Kernel|HELM_[A-Z]|HELM denied |The HELM hook did not allow this action|The HELM hook gave no valid answer|Checking HELM policy`)
	speaks := regexp.MustCompile(`.{0,40}\bHELM\b.{0,40}`)
	read := 0
	check := func(where, text string) {
		t.Helper()
		read++
		if found := speaks.FindString(stays.ReplaceAllString(text, "")); found != "" {
			t.Errorf("%s: HELM speaks: %q", where, found)
		}
	}
	files := func(pattern string) []string {
		t.Helper()
		found, err := filepath.Glob(root + pattern)
		if err != nil || len(found) == 0 {
			t.Fatalf("%s: %d files, %v", pattern, len(found), err)
		}
		return found
	}
	for _, pattern := range []string{
		"core/cmd/helm-ai-kernel/hook*.go", "core/cmd/helm-ai-kernel/setup*.go", "core/cmd/helm-ai-kernel/rules*.go",
		"core/cmd/helm-ai-kernel/console_cmd.go", "core/cmd/helm-ai-kernel/console_rules.go",
		"core/pkg/localconsole/*.go", "core/pkg/ruledraft/*.go", "core/pkg/shellscan/*.go", "core/pkg/actioninbox/deny_feedback.go",
		"examples/agent-wallet/desk/*.go",
	} {
		for _, name := range files(pattern) {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				if text, ok := node.(*ast.BasicLit); ok && text.Kind == token.STRING {
					words, err := strconv.Unquote(text.Value)
					if err != nil {
						t.Fatal(err)
					}
					check(set.Position(text.Pos()).String(), words)
				}
				return true
			})
		}
	}
	comment := regexp.MustCompile(`(?s)/\*.*?\*/|<!--.*?-->|(?m:^|\s)//[^\n]*`)
	for _, pattern := range []string{
		"core/pkg/localconsole/assets/*.js", "core/pkg/localconsole/assets/*.html", "core/pkg/localconsole/assets/*.svg",
		"examples/agent-wallet/web/*.js", "examples/agent-wallet/web/*.html", "examples/agent-wallet/web/*.svg",
	} {
		for _, name := range files(pattern) {
			text, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			for line := range strings.Lines(comment.ReplaceAllString(string(text), "")) {
				check(filepath.Base(name), line)
			}
		}
	}
	if read < 2000 {
		t.Errorf("only %d texts were read", read)
	}
}
