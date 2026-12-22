package verifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/receiptverify"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/verifier/packfs"
)

// receiptDirs are the directories a pack keeps its receipts in: the canonical
// one, and the one of older packs and bundle exports. A pack can hold both, and
// then both hold its receipts.
var receiptDirs = [][]string{{"02_PROOFGRAPH", "receipts"}, {"receipts"}}

// attestationDirs is where a pack keeps signed statements about itself, a
// receipt among them.
var attestationDirs = [][]string{{"07_ATTESTATIONS"}}

// ReceiptFiles lists the receipt files of a pack by their path in it, in the
// order of a walk: the files at any depth under a receipts directory for which
// IsReceiptFile holds, and those there it cannot read, so that the caller fails
// on them. found reports whether the pack has such a directory at all.
//
// It is the one answer to which files of a pack are its receipts. A check that
// picks them itself can pass a pack for the receipts it saw and say nothing
// about one it did not.
//
// It fails for a pack whose signed files are too large to check (SignedFilesSize).
func ReceiptFiles(pack *packfs.FS) (files []string, found bool, err error) {
	if err := checkSignedFilesSize(pack); err != nil {
		return nil, false, err
	}
	return listReceiptFiles(pack)
}

func listReceiptFiles(pack *packfs.FS) (files []string, found bool, err error) {
	return filesUnder(pack, receiptDirs, func(name string) bool {
		if isJSONFile(name) {
			return true
		}
		data, err := pack.ReadFile(name)
		return err != nil || IsReceiptFile(name, data)
	})
}

// These bound the receipt and attestation files of one pack, taken together.
// Reading them as JSON costs time and memory by the value more than by the byte,
// so one limit is not enough. A pack of receipts reaches both limits at about
// the same size, 30 bytes a value.
const (
	MaxSignedFileBytes  = 32 << 20
	MaxSignedFileValues = 1_000_000
)

// SignedFilesSize adds up the receipt and attestation files of a pack.
type SignedFilesSize struct {
	bytes  int64
	values int
}

// Add counts the file name, a slash-separated path in the pack, if it is under a
// receipts directory or is an attestation file. It counts JSON values without
// parsing them: each is the first in its array or object, or has a comma before
// it, or is on a line of its own in a JSON lines file. A bracket or a comma in a
// string counts too.
func (s *SignedFilesSize) Add(name string, data []byte) {
	if placeUnder(strings.Split(path.Clean(name), "/"), receiptDirs) != placeInside && !IsAttestationFile(name) {
		return
	}
	s.bytes += int64(len(data))
	s.values += 1 + bytes.Count(data, []byte(",")) + bytes.Count(data, []byte("[")) + bytes.Count(data, []byte("{"))
	if isJSONLinesFile(name) {
		s.values += bytes.Count(data, []byte("\n"))
	}
}

// Err says which limit the files counted so far are over, if any.
func (s *SignedFilesSize) Err() error {
	if s.bytes > MaxSignedFileBytes {
		return fmt.Errorf("the receipt and attestation files hold %d bytes, and the limit is %d (%s)",
			s.bytes, MaxSignedFileBytes, packfs.Bytes(MaxSignedFileBytes))
	}
	if s.values > MaxSignedFileValues {
		return fmt.Errorf("the receipt and attestation files hold up to %d JSON values, and the limit is %d", s.values, MaxSignedFileValues)
	}
	return nil
}

// checkSignedFilesSize is SignedFilesSize for a pack on disk. It adds up the
// sizes before it reads a file. The check that needs a file reports one that
// cannot be listed or read.
func checkSignedFilesSize(pack *packfs.FS) error {
	files, _, _ := filesUnder(pack, receiptDirs, func(string) bool { return true })
	attestations, _, _ := filesUnder(pack, attestationDirs, isJSONFile)
	files = append(files, attestations...)
	var size SignedFilesSize
	for _, name := range files {
		if info, err := pack.Stat(name); err == nil {
			size.bytes += info.Size()
		}
	}
	if err := size.Err(); err != nil {
		return err
	}
	size = SignedFilesSize{}
	for _, name := range files {
		if data, err := pack.ReadFile(name); err == nil {
			size.Add(name, data)
		}
	}
	return size.Err()
}

// signedFilesTooLarge is checkSignedFilesSize for a check, which reports a pack
// that cannot be opened itself.
func signedFilesTooLarge(bundlePath string) error {
	pack := openPack(bundlePath)
	defer pack.close()
	if pack.fs == nil {
		return nil
	}
	return checkSignedFilesSize(pack.fs)
}

// IsReceiptFile reports whether the file name, a slash-separated path in a
// pack, is one of its receipt files: a .json, .jsonl or .ndjson file under a
// receipts directory, or a file of another name there for which HoldsReceipt
// holds. Names are compared without letter case: r9.JSON and Receipts/ are
// receipts to a reader on a file system that ignores case.
func IsReceiptFile(name string, data []byte) bool {
	return placeUnder(strings.Split(path.Clean(name), "/"), receiptDirs) == placeInside &&
		(isJSONFile(name) || HoldsReceipt(data))
}

// HoldsReceipt reports whether data is JSON that is a receipt or holds one at
// any depth. It holds too for JSON that readers can read differently, because
// it cannot tell what is in that: a member written twice, bytes that are not
// UTF-8, nesting deeper than receiptverify.MaxJSONDepth, or an object with
// something after it.
func HoldsReceipt(data []byte) bool {
	data = bytes.TrimLeft(bytes.TrimPrefix(data, utf8BOM), " \t\r\n")
	if len(data) == 0 || data[0] != '{' && data[0] != '[' {
		// An image or a note. decodeJSON counts brackets before it parses, and
		// would call one with many of them nested too deep.
		return false
	}
	value, err := decodeJSON(data)
	if err != nil {
		var first map[string]json.RawMessage
		return errors.Is(err, receiptverify.ErrJSONTooDeep) || json.Valid(data) ||
			json.NewDecoder(bytes.NewReader(data)).Decode(&first) == nil
	}
	return holdsReceipt(value)
}

// IsAttestationFile reports whether name, a slash-separated path in a pack, is a
// JSON file of its attestations directory, where a receipt can be kept too.
func IsAttestationFile(name string) bool {
	return isJSONFile(name) && placeUnder(strings.Split(path.Clean(name), "/"), attestationDirs) == placeInside
}

// SignedObjects returns the objects in a receipt or attestation file of a pack
// whose signature a check must verify, as json.Decoder.UseNumber decodes them.
// whole is the object that is the whole file, if it declares any signature.
// inner are the signed receipts at any depth inside it, or inside another
// value, in no fixed order. An object inside another value counts only when it
// says it is a receipt, because an attestation can list signatures of other
// kinds.
//
// It looks inside a signed document too: a receipt signature covers 13 members,
// so anyone can add another receipt to a genuine one under a member it does not
// cover. The one signed object a receipt carries by design, its
// organization_runtime_decision_attestation, names the receipt_id it is about
// and is not a receipt. An object of that name with a version of a receipt is
// one.
//
// A .json file is one JSON text, and a JSON lines file has one on each line. A
// UTF-8 byte order mark is read past, as eu_ai_act_profile does, and a file or
// line with nothing in it holds nothing. SignedObjects fails on a text in which
// it cannot be sure to have found every signature.
func SignedObjects(name string, data []byte) (whole map[string]any, inner []map[string]any, err error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	if !isJSONLinesFile(name) {
		value, err := decodeText(data)
		if err != nil {
			return nil, nil, err
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil, innerReceipts(nil, value), nil
		}
		if declaresSignature(object) {
			whole = object
		}
		return whole, receiptsInside(nil, object), nil
	}
	for line := range bytes.Lines(data) {
		value, err := decodeText(line)
		if err != nil {
			return nil, nil, err
		}
		inner = innerReceipts(inner, value)
	}
	return nil, inner, nil
}

// innerReceipts appends the signed receipts in a value: itself, or at any depth
// inside it.
func innerReceipts(found []map[string]any, value any) []map[string]any {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			found = innerReceipts(found, item)
		}
	case map[string]any:
		if isReceipt(value) && declaresSignature(value) {
			found = append(found, value)
		}
		found = receiptsInside(found, value)
	}
	return found
}

// receiptsInside appends the signed receipts inside an object.
func receiptsInside(found []map[string]any, object map[string]any) []map[string]any {
	for name, member := range object {
		if attestation, ok := member.(map[string]any); ok && name == "organization_runtime_decision_attestation" &&
			isReceipt(object) && !hasReceiptVersion(attestation) && !declares(attestation, "receipt_version") {
			for _, inner := range attestation {
				found = innerReceipts(found, inner)
			}
			continue
		}
		found = innerReceipts(found, member)
	}
	return found
}

func isJSONFile(name string) bool {
	return strings.EqualFold(path.Ext(name), ".json") || isJSONLinesFile(name)
}

// isJSONLinesFile reports whether name holds one JSON value on each line.
func isJSONLinesFile(name string) bool {
	return strings.EqualFold(path.Ext(name), ".jsonl") || strings.EqualFold(path.Ext(name), ".ndjson")
}

type place int

const (
	placeElsewhere place = iota
	placeAbove           // a directory on the way to one of dirs
	placeDir             // one of dirs itself
	placeInside
)

func placeUnder(name []string, dirs [][]string) place {
	best := placeElsewhere
	for _, dir := range dirs {
		shared := 0
		for shared < len(name) && shared < len(dir) && strings.EqualFold(name[shared], dir[shared]) {
			shared++
		}
		switch {
		case shared == len(dir) && len(name) > len(dir):
			best = max(best, placeInside)
		case shared == len(dir):
			best = max(best, placeDir)
		case shared == len(name):
			best = max(best, placeAbove)
		}
	}
	return best
}

// filesUnder lists the files at any depth under dirs that keep accepts. A
// directory it cannot list is an error, and so is a symbolic link to a
// directory on the way or inside: a walk does not descend into one, so the
// files behind it would go unread without a word.
func filesUnder(pack *packfs.FS, dirs [][]string, keep func(name string) bool) (files []string, found bool, err error) {
	err = pack.Walk(".", func(name string, entry fs.DirEntry, err error) error {
		if name == "." {
			return err
		}
		where := placeUnder(strings.Split(name, "/"), dirs)
		if where == placeElsewhere {
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			found = found || where == placeDir
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			info, err := pack.Stat(name)
			if err != nil {
				return fmt.Errorf("%s is not read: %w", name, err)
			}
			if info.IsDir() {
				return fmt.Errorf("%s is not read: it is a symbolic link to a directory", name)
			}
		}
		if where == placeInside && keep(name) {
			files = append(files, name)
		}
		return nil
	})
	return files, found, err
}

func (p *packFiles) receiptFiles() ([]string, bool, error) {
	if p.fs == nil {
		if absent(p.err) {
			return nil, false, nil
		}
		return nil, false, p.err
	}
	return listReceiptFiles(p.fs)
}

// signedFiles lists the files a receipt signature is looked for in: the receipt
// files and the JSON files of the attestations directory.
func (p *packFiles) signedFiles() ([]string, error) {
	files, _, err := p.receiptFiles()
	if err != nil || p.fs == nil {
		return nil, err
	}
	attestations, _, err := filesUnder(p.fs, attestationDirs, isJSONFile)
	return append(files, attestations...), err
}

// decodeJSON decodes one JSON text that says the same thing to every reader:
// receiptverify.ValidateJSONStructure refuses one that writes a member twice,
// is not UTF-8 or is nested too deep.
func decodeJSON(text []byte) (any, error) {
	if err := receiptverify.ValidateJSONStructure(text); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var value any
	err := decoder.Decode(&value)
	return value, err
}

// decodeText is decodeJSON for a text that may be empty.
func decodeText(text []byte) (any, error) {
	if len(bytes.TrimSpace(text)) == 0 {
		return nil, nil
	}
	return decodeJSON(text)
}

// declaresSignature reports whether an object declares a signature of its own
// or of a witness.
func declaresSignature(document map[string]any) bool {
	return declares(document, "signature", "signature_version", "witness_signatures")
}

// declares reports whether a document has one of the members, in any letter
// case: encoding/json binds "Signature" to signature, so a receipt that spells
// it that way is signed to one reader and not to another.
func declares(document map[string]any, members ...string) bool {
	for name := range document {
		for _, member := range members {
			if strings.EqualFold(name, member) {
				return true
			}
		}
	}
	return false
}

// isReceipt reports whether an object says it is a receipt. A signature_version
// alone does not: a decision and a permit have one too.
func isReceipt(document map[string]any) bool {
	return hasReceiptVersion(document) || declares(document, "receipt_id", "receipt_version")
}

// hasReceiptVersion reports whether an object has the signature_version of a
// receipt.
func hasReceiptVersion(document map[string]any) bool {
	for name, value := range document {
		version, _ := value.(string)
		if strings.EqualFold(name, "signature_version") && strings.HasPrefix(version, "receipt.") {
			return true
		}
	}
	return false
}

// holdsReceipt reports whether a decoded JSON value is a receipt or holds one
// at any depth. An effect_id is enough here: policy_decision_hashes knows an MCP
// policy receipt by it, and fails one that lacks its other members.
func holdsReceipt(value any) bool {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if holdsReceipt(item) {
				return true
			}
		}
	case map[string]any:
		if isReceipt(value) || declares(value, "effect_id") {
			return true
		}
		for _, member := range value {
			if holdsReceipt(member) {
				return true
			}
		}
	}
	return false
}
