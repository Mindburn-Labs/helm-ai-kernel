package ruledraft

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

const (
	callArgs    = 5  // arguments of a recorded command that go into the sentence
	callArgSize = 48 // a longer one is content, no name
)

// FromCall says rules about a recorded call in words that FromWords reads, the
// widest first and the one about this very call last, so the person goes on from
// a sentence. There is none when the call holds nothing a rule can name.
func FromCall(tool string, input map[string]any) []string {
	text := func(names ...string) string {
		for _, name := range names {
			if value, ok := input[name].(string); ok && value != "" && !strings.ContainsAny(value, "`\n") {
				return value
			}
		}
		return ""
	}
	if command, ok := input["command"].(string); ok && tool != "apply_patch" {
		var rules []string
		for _, said := range sayCommand(command) {
			rules = append(rules, "Ask me before `"+said+"`")
		}
		return rules
	}
	if target, err := url.Parse(text("url")); err == nil && target.Hostname() != "" {
		return []string{"Ask me before agents reach " + target.Hostname()}
	}
	if file := text("file_path", "path", "notebook_path", "filePath"); file != "" && !strings.ContainsAny(file, " ") {
		return []string{"Never touch " + file}
	}
	if strings.HasPrefix(tool, "mcp__") {
		return []string{"Ask me before " + tool}
	}
	return nil
}

// quietPrograms prepare or show something. The act is in the command beside.
var quietPrograms = words(`cd echo printf set export true pwd ls cat test sleep`)

// sayCommand gives the program with its first word, and with every word.
func sayCommand(command string) []string {
	seen := shellscan.ClassifyAt(command, "").Seen
	calls := slices.DeleteFunc(slices.Clone(seen.Calls), func(c shellscan.Call) bool {
		_, written := c.Program.Literal()
		return !written || c.Maybe || c.Unread
	})
	if len(calls) == 0 {
		return nil
	}
	chosen := calls[0]
	for _, call := range calls {
		if name, _ := call.Program.Literal(); !quietPrograms[name] {
			chosen = call
			break
		}
	}
	name, _ := chosen.Program.Literal()
	said := []string{name[strings.LastIndexByte(name, '/')+1:]}
	for _, arg := range chosen.Args {
		text, written := arg.Literal()
		if written && len(said) <= callArgs && len(text) <= callArgSize && !strings.ContainsAny(text, " \t\n`\"'") && strings.Trim(text, "*./") != "" {
			said = append(said, text)
		}
	}
	wide := said[:1]
	if len(said) > 1 && plainWord.MatchString(said[1]) {
		wide = said[:2]
	}
	return slices.Compact([]string{strings.Join(wide, " "), strings.Join(said, " ")})
}

// plainWord is a word such as push in git push, and no file or option.
var plainWord = regexp.MustCompile(`^[a-z][a-z-]*$`)

// AllowCall says rules that let a command through that HELM stopped for want
// of a right, the closest one first. A command that takes files is let through
// for these files alone. There is none when a word of the command is computed,
// or cannot stand in a sentence.
func AllowCall(command, workspace string) []string {
	seen := shellscan.ClassifyAt(command, workspace).Seen
	calls := slices.DeleteFunc(slices.Clone(seen.Calls), func(c shellscan.Call) bool {
		name, _ := c.Program.Literal()
		return !c.Maybe && quietPrograms[name]
	})
	workspace = strings.TrimSuffix(strings.ReplaceAll(workspace, `\`, "/"), "/")
	if len(calls) != 1 || len(calls) != len(seen.Calls) || strings.ContainsAny(workspace, " `\"'") {
		return nil
	}
	var said, files []string
	for i, word := range append([]shellscan.Word{calls[0].Program}, calls[0].Args...) {
		text, written := word.Literal()
		if !written || text == "" || len(text) > callArgSize || strings.ContainsAny(text, " \t\n`\"'*?[") {
			return nil
		}
		if i == 0 {
			text = text[strings.LastIndexByte(text, '/')+1:]
		} else if filePrograms[said[0]] && !strings.HasPrefix(text, "-") {
			if !strings.HasPrefix(text, "/") && !strings.HasPrefix(text, "~/") {
				text = path.Join(workspace, text)
			}
			files = append(files, text)
			continue
		}
		said = append(said, text)
	}
	if len(said) > callArgs+1 || len(files) > 3 {
		return nil
	}
	exact, project := "Allow `"+strings.Join(said, " ")+"`", projectName(workspace)
	if len(files) > 0 {
		exact += " on "
		return []string{exact + strings.Join(files, " and "), exact + workspace + "/*"}
	}
	return []string{exact + " in " + project, exact}
}
