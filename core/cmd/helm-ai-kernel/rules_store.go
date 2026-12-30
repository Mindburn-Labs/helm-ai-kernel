// quantum_posture: rule sets are signed with the classical Ed25519 workstation
// seed and linked with SHA-256; no post-quantum or hybrid primitives are used.

package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// A person's rules stand in <data-dir>/rules/current.json, one signed set at a
// time. Every set that was ever on is kept beside it as set-<seq>.json. The
// last call record names the set that was in force, so a file that is gone,
// changed or put back to an older one is seen, and the hook refuses calls until
// a person has looked. What it cannot see is a journal and rules that are
// removed together.
const (
	rulesDirectory   = "rules"
	currentRulesName = "current.json"
)

// rulesProblem says why nobody can tell which rules are on.
type rulesProblem struct{ what string }

func (p *rulesProblem) Error() string { return p.what }

func rulesProblemf(format string, args ...any) error {
	return &rulesProblem{what: fmt.Sprintf(format, args...)}
}

// rulesInForce is the set a call is judged with. Without a digest no rule was
// ever turned on.
type rulesInForce struct {
	set    callrules.RuleSet
	digest string
	engine *callrules.Engine // nil until load or a trial compiles the rules
	raw    []byte
}

type ruleStore struct {
	dir     string
	key     ed25519.PublicKey
	journal string
}

// openRuleStore finds the rules that the hook of these options obeys, and the
// key that signs them.
func openRuleStore(opts hookOptions) (store ruleStore, seed []byte, err error) {
	if seed, err = resolveWorkstationSigningSeed(opts.DataDir, "", opts.SigningSeedFile); err != nil {
		return store, nil, fmt.Errorf("%w: %w", errHookCallSigner, err)
	}
	dataDir, err := normalizedWorkstationDataDir(opts.DataDir)
	if err != nil {
		return store, nil, err
	}
	key := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return ruleStore{dir: filepath.Join(dataDir, rulesDirectory), key: key, journal: hookCallJournalPath(dataDir, key)}, seed, nil
}

func (s ruleStore) current() string { return filepath.Join(s.dir, currentRulesName) }

func (s ruleStore) kept(seq uint64) string {
	return filepath.Join(s.dir, fmt.Sprintf("set-%d.json", seq))
}

// load reads the rules in force, ready to judge calls.
func (s ruleStore) load() (*rulesInForce, error) {
	rules, err := s.find()
	if err != nil {
		return nil, err
	}
	if rules.engine, err = callrules.Compile(rules.set.Rules); err != nil {
		return nil, rulesProblemf("the rules do not compile: %v", err)
	}
	return rules, nil
}

// find reads the rules in force. A reader can meet a person's change half way,
// so it looks a second time, when nobody is writing, before it reports a
// problem.
func (s ruleStore) find() (*rulesInForce, error) {
	rules, err := s.read()
	if _, isProblem := errors.AsType[*rulesProblem](err); !isProblem {
		return rules, err
	}
	if info, statErr := os.Stat(s.dir); statErr != nil || !info.IsDir() {
		return nil, err
	}
	unlock, lockErr := s.lockAll()
	if lockErr != nil {
		return nil, err
	}
	defer unlock()
	return s.read()
}

// lockAll takes the lock of the journal and then that of the rules.
func (s ruleStore) lockAll() (unlock func(), err error) {
	journal, err := s.lockJournal()
	if err != nil {
		return nil, err
	}
	rules, err := s.lock()
	if err != nil {
		journal()
		return nil, err
	}
	return func() { rules(); journal() }, nil
}

func (s ruleStore) lock() (unlock func(), err error) {
	unlock, held, err := hookDoomLoopFlock(filepath.Join(s.dir, ".lock"), time.Now().Add(hookCallJournalWait))
	if err == nil && !held {
		err = fmt.Errorf("the rules in %s stayed locked for %s", s.dir, hookCallJournalWait)
	}
	return unlock, err
}

func (s ruleStore) read() (*rulesInForce, error) {
	// The journal comes first: the rules can only have moved on since.
	named, err := s.lastNamed()
	if err != nil {
		return nil, err
	}
	kept, err := s.keptNumbers()
	if err != nil {
		return nil, err
	}
	raw, err := readSignedFile(s.current())
	if errors.Is(err, fs.ErrNotExist) {
		if named == "" && len(kept) == 0 {
			return &rulesInForce{}, nil
		}
		return nil, rulesProblemf("rules were on, and the file that holds them is gone (%s)", s.current())
	}
	if err != nil {
		return nil, rulesProblemf("the rules cannot be read: %v", err)
	}
	set, digest, err := callrules.OpenRuleSet(s.key, raw)
	if err != nil {
		return nil, rulesProblemf("%s was changed outside the Kernel: %v", s.current(), err)
	}
	if newest, _ := s.newestSound(kept, set.Seq, math.MaxUint64); newest.Seq > 0 || !s.follows(kept, set, digest, named) {
		return nil, rulesProblemf("%s holds an older set of rules than the last one that was on", s.current())
	}
	return &rulesInForce{set: set, digest: digest, raw: raw}, nil
}

// lastNamed is the digest of the rule set that the last call record names.
func (s ruleStore) lastNamed() (string, error) {
	end, err := s.journalEnd()
	if err == nil {
		err = s.endProblem(end)
	}
	if err != nil || end.record == nil {
		return "", err
	}
	return end.record.Binding.RuleSetSHA256, nil
}

func (s ruleStore) journalEnd() (journalEnd, error) {
	file, err := os.Open(s.journal)
	if errors.Is(err, fs.ErrNotExist) {
		return journalEnd{}, nil
	}
	if err != nil {
		return journalEnd{}, err
	}
	defer file.Close()
	return readJournalEnd(file, s.key)
}

// endProblem says why the end of the journal cannot tell which rules are on. A
// part of a record matters only when rules were ever on: it can have named newer
// ones than the record before it.
func (s ruleStore) endProblem(end journalEnd) error {
	if end.bad != nil {
		return rulesProblemf("the last record of %s cannot be trusted: %v", s.journal, end.bad)
	}
	if end.torn() && s.everOn(end) {
		return rulesProblemf("the last record of %s was written only in part, so nobody can tell which rules it named", s.journal)
	}
	return nil
}

func (s ruleStore) everOn(end journalEnd) bool {
	if end.record != nil && end.record.Binding.RuleSetSHA256 != "" {
		return true
	}
	kept, err := s.keptNumbers()
	if err != nil || len(kept) > 0 {
		return true
	}
	_, err = os.Lstat(s.current())
	return !errors.Is(err, fs.ErrNotExist)
}

// mendJournal ends what endProblem says, once a person has put rules in force
// that do not rest on it. Nothing is deleted: a part of a record goes into a file
// beside the journal, and a journal whose last line is no record goes aside as a
// whole. The caller holds the lock of the journal.
func (s ruleStore) mendJournal() error {
	file, err := os.OpenFile(s.journal, os.O_RDWR, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	end, err := readJournalEnd(file, s.key)
	if err != nil {
		return err
	}
	if end.bad == nil {
		if end.torn() {
			return setTornAside(file, end)
		}
		return nil
	}
	for number := 1; ; number++ {
		aside := setAsideName(s.journal, number)
		if _, err := os.Lstat(aside); errors.Is(err, fs.ErrNotExist) {
			return os.Rename(s.journal, aside)
		} else if err != nil {
			return err
		}
	}
}

// keptNumbers lists the sets that stand beside the current one, newest first.
func (s ruleStore) keptNumbers() (kept []uint64, err error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, rulesProblemf("the rules cannot be read: %v", err)
	}
	for _, entry := range entries {
		number, isSet := strings.CutPrefix(strings.TrimSuffix(entry.Name(), ".json"), "set-")
		if seq, err := strconv.ParseUint(number, 10, 64); isSet && err == nil {
			kept = append(kept, seq)
		}
	}
	slices.Sort(kept)
	slices.Reverse(kept)
	return kept, nil
}

// follows reports whether the set is the named one or came after it.
func (s ruleStore) follows(kept []uint64, set callrules.RuleSet, digest, named string) bool {
	for {
		if named == "" || digest == named || set.PreviousSHA256 == named {
			return true
		}
		before, beforeDigest := s.newestSound(kept, 0, set.Seq)
		if before.Seq == 0 || beforeDigest != set.PreviousSHA256 {
			return false
		}
		set, digest = before, beforeDigest
	}
}

func (s ruleStore) openKept(seq uint64) (callrules.RuleSet, string, error) {
	raw, err := readSignedFile(s.kept(seq))
	if err != nil {
		return callrules.RuleSet{}, "", err
	}
	set, digest, err := callrules.OpenRuleSet(s.key, raw)
	if err == nil && set.Seq != seq {
		err = fmt.Errorf("%s holds set %d", s.kept(seq), set.Seq)
	}
	return set, digest, err
}

// newestSound is the newest of these sets that the key signed and whose number
// is between the two, or none.
func (s ruleStore) newestSound(kept []uint64, above, below uint64) (callrules.RuleSet, string) {
	for _, seq := range kept {
		if seq <= above {
			break
		}
		if seq >= below {
			continue
		}
		if set, digest, err := s.openKept(seq); err == nil {
			return set, digest
		}
	}
	return callrules.RuleSet{}, ""
}

// named finds the rules with these ids in the sets that were ever on, the
// newest form of each. A rule nobody can find is left out.
func (s ruleStore) named(ids []string) (found []callrules.Rule, err error) {
	kept, err := s.keptNumbers()
	if err != nil {
		return nil, err
	}
	newest := map[string]callrules.Rule{}
	add := func(set callrules.RuleSet, _ string, err error) {
		for _, rule := range set.Rules {
			if _, known := newest[rule.ID]; err == nil && !known && slices.Contains(ids, rule.ID) {
				newest[rule.ID] = rule
			}
		}
	}
	if raw, err := readSignedFile(s.current()); err == nil {
		add(callrules.OpenRuleSet(s.key, raw))
	}
	for _, seq := range kept {
		if len(newest) == len(ids) {
			break
		}
		add(s.openKept(seq))
	}
	for _, id := range ids {
		if rule, ok := newest[id]; ok {
			found = append(found, rule)
		}
	}
	return found, nil
}

// errRulesMoved says that the rules are not those that somebody has read.
var errRulesMoved = errors.New("the rules were changed meanwhile")

// change writes the next rule set. seen is the digest of the set that the
// person has read; when another one is on by now nothing changes. It is also
// how a person repairs rules that the hook cannot trust: the new set starts
// from the newest sound one and follows the set that the last call record names,
// and a journal that ends in no record is mended.
func (s ruleStore) change(seed []byte, seen string, edit func([]callrules.Rule) ([]callrules.Rule, error)) (*rulesInForce, error) {
	if err := ensurePrivateDirectory(s.dir); err != nil {
		return nil, err
	}
	unlock, err := s.lockAll()
	if err != nil {
		return nil, err
	}
	defer unlock()

	before, err := s.base()
	if err != nil {
		return nil, err
	}
	if before.digest != seen {
		return nil, errRulesMoved
	}
	rules, err := edit(before.set.Rules)
	if err != nil {
		return nil, err
	}
	next := callrules.RuleSet{
		Seq:            before.set.Seq + 1,
		PreviousSHA256: before.digest,
		ChangedAt:      hookNow().Format(time.RFC3339Nano),
		Rules:          rules,
	}
	// A set that another key signed, or a damaged one, keeps its file.
	for {
		if _, err := os.Lstat(s.kept(next.Seq)); errors.Is(err, fs.ErrNotExist) {
			break
		} else if err != nil {
			return nil, err
		}
		next.Seq++
	}
	raw, digest, err := callrules.SealRuleSet(seed, next)
	if err != nil {
		return nil, err
	}
	// The copy of a set comes after the set itself. If the program ended between
	// the two, the copy that is missing is made now.
	if before.raw != nil {
		if err := replacePrivateFile(s.kept(before.set.Seq), before.raw); err != nil {
			return nil, err
		}
	}
	if err := replacePrivateFile(s.current(), raw); err != nil {
		return nil, err
	}
	if err := replacePrivateFile(s.kept(next.Seq), raw); err != nil {
		return nil, err
	}
	if err := s.mendJournal(); err != nil {
		return nil, fmt.Errorf("the rules are set, and the call journal cannot be mended: %w", err)
	}
	set, _, err := callrules.OpenRuleSet(s.key, raw)
	return &rulesInForce{set: set, digest: digest, raw: raw}, err
}

// base is the set that a change starts from: the one in force, or, when nobody
// can tell which one that is, the newest one that this key signed.
func (s ruleStore) base() (*rulesInForce, error) {
	before, err := s.read()
	if _, isProblem := errors.AsType[*rulesProblem](err); !isProblem {
		return before, err
	}
	kept, err := s.keptNumbers()
	if err != nil {
		return nil, err
	}
	end, err := s.journalEnd()
	if err != nil {
		return nil, err
	}
	named := ""
	if end.record != nil {
		named = end.record.Binding.RuleSetSHA256
	}
	base := &rulesInForce{}
	base.set, base.digest = s.newestSound(kept, 0, math.MaxUint64)
	if raw, err := readSignedFile(s.current()); err == nil {
		if set, digest, err := callrules.OpenRuleSet(s.key, raw); err == nil && set.Seq > base.set.Seq {
			base = &rulesInForce{set: set, digest: digest, raw: raw}
		}
	}
	if !s.follows(kept, base.set, base.digest, named) {
		base.digest = named
	}
	return base, nil
}

// unchanged reports whether the rules on disk are still these.
func (s ruleStore) unchanged(rules *rulesInForce) bool {
	raw, err := readSignedFile(s.current())
	if errors.Is(err, fs.ErrNotExist) {
		return rules.raw == nil
	}
	return err == nil && bytes.Equal(raw, rules.raw)
}

// replacePrivateFile puts a file of mode 0600 in the place of another in one
// step. The caller holds the lock of the directory.
func replacePrivateFile(path string, data []byte) error {
	pending := path + ".new"
	if err := os.Remove(pending); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeNewFile(pending, data, 0o600); err != nil {
		return err
	}
	return os.Rename(pending, path)
}

// readSignedFile reads a file that holds one signed document. It does not
// follow a link and reads nothing larger than such a document can be.
func readSignedFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > callrules.MaxSignedBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, callrules.MaxSignedBytes)
	}
	return readRegularFile(path, filepath.Base(path))
}
