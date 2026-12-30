// quantum_posture: script files, repositories and sessions are named by
// classical SHA-256 digests; nothing is signed here.

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"mvdan.cc/sh/v3/syntax"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gitsnapshot"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// This file knows which scripts the hook lets run without judging what they
// do: those that hold what they held in the repository's commit when the
// session began, and those whose content the owner approved.
//
// The hook keeps that commit when a session makes its first call, before the
// call is judged, and never changes it: a script the agent commits later is
// not in it. Only the repository the session began in is kept. A repository
// cloned or made later is as unknown as a file written later.
//
// All of it lies in directories no call of an agent may name (see
// workstationPathGuard). The mark in hookSessionMarks is made before the
// record, so a record that is gone is noticed and is not made again from
// whatever is committed by then.

const (
	hookTrustDirectory = "trust"
	hookSessionRecords = hookTrustDirectory + "/sessions"
	hookApprovals      = hookTrustDirectory + "/approved"
	hookSessionMarks   = "state/hook-sessions"
	// hookRecordWait is how long a call waits for the record another call of
	// the same session is making at that moment.
	hookRecordWait = 500 * time.Millisecond
)

// newHookScriptTrust keeps where the session began, when this is its first
// call, and returns what the hook knows of its scripts.
func newHookScriptTrust(dataDir string, payload preToolPayload) shellscan.ScriptTrust {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	snapshot, known := hookSessionBaseline(dataDir, strings.TrimSpace(payload.SessionID), payload.CWD)
	return hookScriptTrustSince(dataDir, snapshot, known)
}

// keptHookScriptTrust is what the hook knows of the scripts of a session that
// is on record. It keeps nothing itself.
func keptHookScriptTrust(dataDir, sessionID string) shellscan.ScriptTrust {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	snapshot, _ := readHookSession(dataDir, hookSessionKey(strings.TrimSpace(sessionID)))
	return hookScriptTrustSince(dataDir, snapshot, snapshot.Commit != "")
}

func hookScriptTrustSince(dataDir string, snapshot gitsnapshot.Snapshot, known bool) shellscan.ScriptTrust {
	var files *gitsnapshot.Files
	opened := false
	return func(file string, content []byte, cwd string) (string, bool) {
		if known && !opened {
			opened = true
			files, _ = gitsnapshot.Open(snapshot)
		}
		if files != nil {
			if name, inside := files.Within(file); inside {
				root := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(file)), "/"+name)
				if files.Unchanged(file, content) {
					return root, true
				}
			}
		}
		repository, root := hookRepository(cwd)
		_, err := os.Stat(hookApprovalFile(dataDir, repository, content))
		return root, err == nil
	}
}

// hookSessionBaseline returns the repository and commit a session began at.
// There is none for a session that began outside a repository, and none when
// the record cannot be read or is gone.
func hookSessionBaseline(dataDir, sessionID, cwd string) (snapshot gitsnapshot.Snapshot, known bool) {
	if sessionID == "" {
		return snapshot, false
	}
	key := hookSessionKey(sessionID)
	read := func() (found bool) {
		snapshot, found = readHookSession(dataDir, key)
		return found
	}
	if read() {
		return snapshot, snapshot.Commit != ""
	}
	mark := filepath.Join(dataDir, filepath.FromSlash(hookSessionMarks), key)
	if err := os.MkdirAll(filepath.Dir(mark), 0o700); err != nil {
		return snapshot, false
	}
	marked, err := os.OpenFile(mark, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: as above.
	if err != nil {
		for end := time.Now().Add(hookRecordWait); errors.Is(err, fs.ErrExist) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if read() {
				return snapshot, snapshot.Commit != ""
			}
		}
		return gitsnapshot.Snapshot{}, false
	}
	_ = marked.Close()
	if snapshot, err = gitsnapshot.Head(cwd); err != nil {
		snapshot = gitsnapshot.Snapshot{} // kept as such: the session has no baseline
	}
	if err := writeHookTrust(hookSessionRecord(dataDir, key), snapshot); err != nil {
		return gitsnapshot.Snapshot{}, false
	}
	return snapshot, snapshot.Commit != ""
}

func hookSessionRecord(dataDir, key string) string {
	return filepath.Join(dataDir, filepath.FromSlash(hookSessionRecords), key+".json")
}

func readHookSession(dataDir, key string) (snapshot gitsnapshot.Snapshot, found bool) {
	raw, err := os.ReadFile(hookSessionRecord(dataDir, key)) //nolint:gosec // G304: a file of the hook's own data directory, named by a digest.
	if err == nil {
		err = json.Unmarshal(raw, &snapshot)
	}
	return snapshot, err == nil
}

// writeHookTrust writes a file under its name only once it is complete, and
// leaves one that is there as it is.
func writeHookTrust(file string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	pending, err := os.CreateTemp(filepath.Dir(file), ".pending-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(pending.Name()) }()
	_, err = pending.Write(append(raw, '\n'))
	if err := errors.Join(err, pending.Sync(), pending.Close()); err != nil {
		return err
	}
	if err := os.Link(pending.Name(), file); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// hookRepository is the folder an approval is for: the repository a script runs
// in, or the folder it runs in outside of one. named is how cwd names it.
func hookRepository(cwd string) (repository, named string) {
	if repository, named = gitsnapshot.TopLevel(cwd); repository != "" {
		return repository, named
	}
	if resolved, err := filepath.EvalSymlinks(cwd); err == nil {
		return resolved, cwd
	}
	return cwd, cwd
}

func hookApprovalFile(dataDir, repository string, content []byte) string {
	digest := sha256.Sum256(content)
	name := sha256.Sum256([]byte("helm-hook-approved-script\x00" + repository + "\x00" + hex.EncodeToString(digest[:])))
	return filepath.Join(dataDir, filepath.FromSlash(hookApprovals), hex.EncodeToString(name[:])+".json")
}

// hookApprovalHint is the command by which the owner lets the scripts of a
// refused call run as they are now.
func hookApprovalHint(opts hookOptions, scripts []shellscan.ScriptFile) string {
	if len(scripts) == 0 || strings.TrimSpace(opts.DataDir) == "" {
		return ""
	}
	repository, _ := hookRepository(scripts[0].CWD)
	words := []string{kernelCLIName, "hook", "approve", "--in", repository}
	if opts.DataDir != defaultSetupDataDir() {
		words = append(words, "--data-dir", opts.DataDir)
	}
	for _, script := range scripts {
		if other, _ := hookRepository(script.CWD); other != repository {
			continue // the owner is asked for it once these are approved
		}
		digest := sha256.Sum256(script.Content)
		words = append(words, hex.EncodeToString(digest[:])+":"+script.Path)
	}
	for i, word := range words {
		quoted, err := syntax.Quote(word, syntax.LangBash)
		if err != nil {
			return ""
		}
		words[i] = quoted
	}
	return " To let this content run from now on, the owner reads it and enters in a terminal: " + strings.Join(words, " ") + "."
}

// hookApprovalRecord is what is kept of one approval, for whoever reads the
// directory. The hook looks for the file by its name alone.
type hookApprovalRecord struct {
	Path       string    `json:"path"`
	Repository string    `json:"repository"`
	SHA256     string    `json:"sha256"`
	ApprovedAt time.Time `json:"approved_at"`
}

// hookApprovePhrase finds the command in what an agent runs, whatever name the
// program goes by there.
var hookApprovePhrase = regexp.MustCompile(`(?i)\bhook['"\s,\\]+approve\b`)

// hookOwnerInput is the terminal an approval is confirmed in, replaced in
// tests. A program an agent starts has none.
var hookOwnerInput = func() (io.Reader, bool) {
	terminal := isatty.IsTerminal(os.Stdin.Fd()) || isatty.IsCygwinTerminal(os.Stdin.Fd())
	return os.Stdin, terminal && os.Getenv("CLAUDECODE") == ""
}

// runHookApproveCmd lets scripts run as they are now: each is named with the
// digest of what the hook refused, so a file that changed since is not
// approved unseen.
func runHookApproveCmd(args []string, stdout, stderr io.Writer) int {
	dataDir, repository := defaultSetupDataDir(), ""
	flags := flag.NewFlagSet("hook approve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&dataDir, "data-dir", dataDir, "Directory for Kernel local state")
	flags.StringVar(&repository, "in", "", "The repository or folder the scripts may run in")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, values ...any) int {
		fmt.Fprintf(stderr, "hook approve: "+format+"\n", values...)
		return 2
	}
	if flags.NArg() == 0 || !filepath.IsAbs(repository) || strings.TrimSpace(dataDir) == "" {
		return fail("name the repository and each script, --in DIR SHA256:PATH, as the refusal of the hook does")
	}
	repository, _ = hookRepository(repository)
	input, terminal := hookOwnerInput()
	if !terminal {
		return fail("only the owner approves a script, in a terminal of their own")
	}
	type approval struct {
		file   string
		record hookApprovalRecord
	}
	var approvals []approval
	for _, named := range flags.Args() {
		digest, file, ok := strings.Cut(named, ":")
		if !ok || len(digest) != 2*sha256.Size || !filepath.IsAbs(file) {
			return fail("%q is not SHA256:PATH with a full path", named)
		}
		content, err := os.ReadFile(file) //nolint:gosec // G304: the owner names the file.
		if err != nil {
			return fail("%v", err)
		}
		if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != digest {
			return fail("%s is not what the hook refused any more: let the agent run it again", file)
		}
		approvals = append(approvals, approval{
			hookApprovalFile(dataDir, repository, content),
			hookApprovalRecord{Path: file, Repository: repository, SHA256: digest, ApprovedAt: hookNow()},
		})
		fmt.Fprintf(stdout, "%s\n  sha256 %s\n", file, digest)
	}
	fmt.Fprintf(stdout, "Agents may then run this content in %s without the Kernel judging what it does.\nType yes to approve: ", repository)
	answer, _ := bufio.NewReader(io.LimitReader(input, 64)).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		fmt.Fprintln(stderr, "hook approve: nothing was approved")
		return 1
	}
	for _, one := range approvals {
		if err := writeHookTrust(one.file, one.record); err != nil {
			return fail("%v", err)
		}
	}
	fmt.Fprintln(stdout, "Approved.")
	return 0
}
