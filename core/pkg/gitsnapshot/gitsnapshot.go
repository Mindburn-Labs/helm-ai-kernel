// quantum_posture: git names its objects by a classical SHA-1 or SHA-256
// digest. This package only checks those names; it signs nothing.

// Package gitsnapshot answers one question without running git: does a file on
// this machine still hold what one commit of its repository holds?
//
// Only the identifier of the commit is trusted. Every object read on the way
// from it to the file is checked against the digest that names it, so a
// repository whose files were rewritten meanwhile gives "no", never a wrong
// "yes". What cannot be read (an object that is not here, a repository with the
// reftable format, a submodule) is a "no" too.
package gitsnapshot

import (
	"bufio"
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: the name git gives an object, not a choice of this package.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Snapshot names a repository on this machine and one of its commits.
type Snapshot struct {
	// Root is the top-level folder, with symbolic links resolved.
	Root string `json:"root"`
	// Path is the same folder as it was named, when that differs.
	Path string `json:"path,omitempty"`
	// Commit is the object name of the commit.
	Commit string `json:"commit"`
}

const (
	maxTextBytes = 1 << 20  // a small file of the repository, such as HEAD
	maxRefsBytes = 64 << 20 // packed-refs
	maxLinks     = 40
)

var errNotFound = errors.New("not found")

// Head names the repository dir is in and the commit that is checked out.
func Head(dir string) (Snapshot, error) {
	if !filepath.IsAbs(dir) {
		return Snapshot{}, errors.New("the folder is not absolute")
	}
	root, named := TopLevel(dir)
	if root == "" {
		return Snapshot{}, fmt.Errorf("no git repository at or above the folder: %w", errNotFound)
	}
	git, common, err := gitFolders(root)
	if err != nil {
		return Snapshot{}, err
	}
	commit, err := resolveRef(git, common, "HEAD")
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{Root: root, Commit: commit}
	if named != root {
		snapshot.Path = named
	}
	return snapshot, nil
}

// TopLevel is the top-level folder of the repository that holds dir, with
// symbolic links resolved, and the same folder as dir names it. Both are empty
// when there is no repository.
func TopLevel(dir string) (root, named string) {
	dir = filepath.Clean(dir)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", ""
	}
	for root = resolved; ; root = filepath.Dir(root) {
		if _, _, err := gitFolders(root); err == nil {
			if named, ok := strings.CutSuffix(dir, strings.TrimPrefix(resolved, root)); ok && named != "" {
				return root, named
			}
			return root, root
		}
		if root == filepath.Dir(root) {
			return "", ""
		}
	}
}

// gitFolders finds the folder with the HEAD of the working tree at root, and
// the one with its branches and objects, which a linked working tree shares.
func gitFolders(root string) (git, common string, err error) {
	git = filepath.Join(root, ".git")
	info, err := os.Stat(git)
	if err != nil {
		return "", "", err
	}
	if !info.IsDir() {
		text, err := readText(git, maxTextBytes)
		if err != nil {
			return "", "", err
		}
		folder, ok := strings.CutPrefix(text, "gitdir:")
		if !ok {
			return "", "", errors.New(".git is not a repository")
		}
		if git = strings.TrimSpace(folder); !filepath.IsAbs(git) {
			git = filepath.Join(root, git)
		}
	}
	if _, err := os.Stat(filepath.Join(git, "HEAD")); err != nil {
		return "", "", err
	}
	common = git
	if text, err := readText(filepath.Join(git, "commondir"), maxTextBytes); err == nil {
		if common = text; !filepath.IsAbs(common) {
			common = filepath.Join(git, common)
		}
	}
	return git, common, nil
}

// readText reads a small regular file and trims it.
func readText(file string, limit int64) (string, error) {
	info, err := os.Stat(file)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return "", errors.New("not a file this package reads")
	}
	text, err := os.ReadFile(file) //nolint:gosec // G304: a file of the repository being looked at.
	return strings.TrimSpace(string(text)), err
}

// resolveRef follows a reference to the commit it names.
func resolveRef(git, common, name string) (string, error) {
	for range 8 {
		text, err := readText(filepath.Join(git, filepath.FromSlash(name)), maxTextBytes)
		if err != nil && git != common {
			text, err = readText(filepath.Join(common, filepath.FromSlash(name)), maxTextBytes)
		}
		if err != nil {
			text, err = packedRef(common, name)
		}
		if err != nil {
			return "", err
		}
		target, symbolic := strings.CutPrefix(text, "ref:")
		if !symbolic {
			if newHash(text) == nil {
				return "", errors.New("the reference names no object")
			}
			return text, nil
		}
		if name = strings.TrimSpace(target); !strings.HasPrefix(name, "refs/") || path.Clean(name) != name {
			return "", errors.New("the reference has a name git does not give")
		}
	}
	return "", errors.New("the references go round")
}

func packedRef(common, name string) (string, error) {
	refs, err := readText(filepath.Join(common, "packed-refs"), maxRefsBytes)
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(refs, "\n") {
		if id, ref, ok := strings.Cut(strings.TrimSpace(line), " "); ok && ref == name {
			return id, nil
		}
	}
	return "", errNotFound
}

// newHash returns the digest that gives a name like id, or nil when id is none.
func newHash(id string) hash.Hash {
	if _, err := hex.DecodeString(id); err != nil || strings.ToLower(id) != id {
		return nil
	}
	switch len(id) {
	case 2 * sha1.Size:
		return sha1.New() //nolint:gosec // G401: see the import.
	case 2 * sha256.Size:
		return sha256.New()
	}
	return nil
}

// Files are the files of one commit.
type Files struct {
	root, alias string
	tree        string // the object name of the top-level tree
	store       objectStore
	trees       map[string]map[string]entry
	// folders holds the folders found to be in the commit and no link.
	folders map[string]bool
}

type entry struct{ mode, id string }

const (
	modeTree = "40000"
	modeLink = "120000"
)

// Open reads the commit a snapshot names.
func Open(snapshot Snapshot) (*Files, error) {
	root := snapshot.Root
	if resolved, err := filepath.EvalSymlinks(root); err != nil || resolved != root {
		return nil, errors.New("the folder of the repository is not where it was")
	}
	_, common, err := gitFolders(root)
	if err != nil {
		return nil, err
	}
	files := &Files{root: root, store: openStore(common), trees: map[string]map[string]entry{}, folders: map[string]bool{}}
	if snapshot.Path != "" {
		if resolved, err := filepath.EvalSymlinks(snapshot.Path); err == nil && resolved == root {
			files.alias = snapshot.Path
		}
	}
	kind, commit, err := files.store.read(snapshot.Commit)
	if err != nil {
		return nil, err
	}
	line, _, _ := bytes.Cut(commit, []byte("\n"))
	tree, ok := strings.CutPrefix(string(line), "tree ")
	if kind != "commit" || !ok {
		return nil, errors.New("the object is not a commit")
	}
	files.tree = tree
	return files, nil
}

// Within gives the name of file inside the repository.
func (f *Files) Within(file string) (string, bool) {
	file = filepath.Clean(file)
	for _, root := range []string{f.root, f.alias} {
		if root == "" {
			continue
		}
		if name, ok := strings.CutPrefix(file, strings.TrimSuffix(root, string(filepath.Separator))+string(filepath.Separator)); ok && name != "" {
			return filepath.ToSlash(name), true
		}
	}
	return "", false
}

// Unchanged reports that file, which holds content, is a file of the commit
// with the same content under the same name. A symbolic link on the way counts
// only when the commit holds the same link.
func (f *Files) Unchanged(file string, content []byte) bool {
	name, ok := f.Within(file)
	if !ok {
		return false
	}
	parts := strings.Split(name, "/")
	links := 0
	for i := 0; i < len(parts); i++ {
		at := strings.Join(parts[:i+1], "/")
		if i < len(parts)-1 && f.folders[at] {
			continue
		}
		held, ok := f.entry(parts[:i+1])
		if !ok {
			return false
		}
		here := filepath.Join(f.root, filepath.FromSlash(at))
		info, err := os.Lstat(here)
		switch {
		case err != nil:
			return false
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(here)
			target = filepath.ToSlash(target)
			if links++; err != nil || held.mode != modeLink || links > maxLinks || path.IsAbs(target) || f.blobName([]byte(target)) != held.id {
				return false
			}
			next := path.Join(path.Dir(at), target)
			if next == "." || next == ".." || strings.HasPrefix(next, "../") {
				return false
			}
			parts, i = append(strings.Split(next, "/"), parts[i+1:]...), -1
		case i < len(parts)-1:
			if held.mode != modeTree || !info.IsDir() {
				return false
			}
			f.folders[at] = true
		default:
			return strings.HasPrefix(held.mode, "100") && info.Mode().IsRegular() && f.blobName(content) == held.id
		}
	}
	return false
}

// blobName is the name git gives a file with this content.
func (f *Files) blobName(content []byte) string { return objectName(f.tree, "blob", content) }

// objectName is the name of an object, by the digest that made the name like.
func objectName(like, kind string, content []byte) string {
	digest := newHash(like)
	if digest == nil {
		return ""
	}
	fmt.Fprintf(digest, "%s %d\x00", kind, len(content))
	digest.Write(content)
	return hex.EncodeToString(digest.Sum(nil))
}

// entry finds a file or folder in the commit.
func (f *Files) entry(parts []string) (entry, bool) {
	at := entry{mode: modeTree, id: f.tree}
	for _, part := range parts {
		if at.mode != modeTree {
			return entry{}, false
		}
		entries, err := f.entries(at.id)
		if err != nil {
			return entry{}, false
		}
		next, ok := entries[part]
		if !ok {
			return entry{}, false
		}
		at = next
	}
	return at, true
}

func (f *Files) entries(id string) (map[string]entry, error) {
	if known, ok := f.trees[id]; ok {
		return known, nil
	}
	kind, content, err := f.store.read(id)
	if err != nil {
		return nil, err
	}
	if kind != "tree" {
		return nil, errors.New("the object is not a tree")
	}
	entries := map[string]entry{}
	size := len(id) / 2
	for reader := bufio.NewReader(bytes.NewReader(content)); ; {
		head, err := reader.ReadString(0)
		if errors.Is(err, io.EOF) && head == "" {
			break
		}
		if err != nil {
			return nil, err
		}
		mode, name, ok := strings.Cut(strings.TrimSuffix(head, "\x00"), " ")
		raw := make([]byte, size)
		if _, err := io.ReadFull(reader, raw); err != nil || !ok {
			return nil, errors.New("the tree is damaged")
		}
		entries[name] = entry{mode: mode, id: hex.EncodeToString(raw)}
	}
	f.trees[id] = entries
	return entries, nil
}
