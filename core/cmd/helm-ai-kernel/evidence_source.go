package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"

	evidencepkg "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/evidence"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/evidencepack"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/spendproxy"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/workstation"
)

const packManifestPath = "manifest.json"

// unlistedPackFiles are the files of a pack that its index cannot list: the
// index itself and what is written after it.
var unlistedPackFiles = []string{
	evidenceBundleIndexPath,
	evidenceBundleIndexPath + ".sig",
	packManifestPath,
	evidencepack.SavingsManifestSigPath,
	"01_SCORE.json",
	"01_SCORE.json.sha256",
	"01_SCORE.json.sig",
	evidencepkg.EvidencePackSealPath,
	"07_ATTESTATIONS/conformance_report.sig",
}

// checkEvidencePack reports why dir is not an evidence pack. A pack lists its
// files in 00_INDEX.json or manifest.json; a folder with any other file is not
// one.
func checkEvidencePack(dir string) error {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	listed, err := listedPackFiles(root)
	if err != nil {
		return fmt.Errorf("not an evidence pack: %w", err)
	}
	return filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		switch {
		case !info.Mode().IsRegular():
			return fmt.Errorf("not an evidence pack: %s is a link or a special file", name)
		case listed[name], slices.Contains(unlistedPackFiles, name), isPlaceholder(info):
			return nil
		}
		return fmt.Errorf("not an evidence pack: %s is not listed in its 00_INDEX.json or manifest.json", name)
	})
}

// listedPackFiles returns the paths that the index and the manifest of a pack
// list, in each of the forms that the kernel writes.
func listedPackFiles(root string) (map[string]bool, error) {
	listed := map[string]bool{}
	found := false
	for _, name := range []string{evidenceBundleIndexPath, packManifestPath} {
		//nolint:gosec // G304: the folder is the caller's flag.
		data, err := os.ReadFile(filepath.Join(root, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = true
		var list struct {
			Entries []struct {
				Path string `json:"path"`
			} `json:"entries"`
			Files      map[string]json.RawMessage `json:"files"`
			FileHashes map[string]json.RawMessage `json:"file_hashes"`
		}
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, entry := range list.Entries {
			listed[path.Clean(entry.Path)] = true
		}
		for _, files := range []map[string]json.RawMessage{list.Files, list.FileHashes} {
			for file := range files {
				listed[path.Clean(file)] = true
			}
		}
	}
	if !found {
		return nil, errors.New("it has no 00_INDEX.json or manifest.json")
	}
	return listed, nil
}

// isPlaceholder holds for a file that says nothing: an empty one, the one that
// keeps an empty folder in git, and the one that macOS leaves in a folder.
func isPlaceholder(info fs.FileInfo) bool {
	return info.Size() == 0 || info.Name() == ".gitkeep" || info.Name() == ".DS_Store"
}

// belongsWithReceipts reports whether pack create takes a file of a receipts
// folder: a document with a receipt in it, or what the kernel writes beside one.
func belongsWithReceipts(name string, data []byte) bool {
	base := filepath.Base(name)
	switch base {
	case "proofgraph.json", "trust_roots.json", portableEvaluateEvidencePack,
		spendproxy.ReceiptLogName, spendproxy.TrustedKeyFileName:
		return true
	}
	switch filepath.Ext(base) {
	case ".sig", ".sha256", ".pub":
		return true
	case ".blob": // An artifact is named by its hash.
		sum := sha256.Sum256(data)
		return base == hex.EncodeToString(sum[:])+".blob"
	case ".jsonl", ".ndjson":
		for line := range bytes.Lines(data) {
			if line = bytes.TrimSpace(line); len(line) > 0 && !isReceiptDocument(line) && !isCallRecord(line) {
				return false
			}
		}
		return true
	}
	return isReceiptDocument(data)
}

// isReceiptDocument holds for one JSON document with a receipt in it.
// HoldsReceipt alone also holds for JSON that readers can read differently.
func isReceiptDocument(data []byte) bool {
	return receiptverify.ValidateJSONStructure(data) == nil && verifier.HoldsReceipt(data)
}

// isCallRecord holds for a line of the hook's record of calls.
func isCallRecord(line []byte) bool {
	_, err := workstation.ParseCallRecord(line)
	return err == nil
}
