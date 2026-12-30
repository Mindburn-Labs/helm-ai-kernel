package verifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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

// intotoProvenance is the one attestation file without a JSON extension that is
// parsed, and only when AttestationHoldsEnvelope holds for it: conformance gate G0
// takes a build provenance under this name too.
const intotoProvenance = "07_ATTESTATIONS/provenance.intoto"

// provenanceFiles are the names gate G0 takes a build provenance under, and
// provenanceTypes the DSSE payload types of one (IsUncheckedProvenance).
var (
	provenanceFiles = []string{"07_ATTESTATIONS/provenance.json", "07_ATTESTATIONS/provenance.jsonl", intotoProvenance}
	provenanceTypes = []string{"application/vnd.in-toto+json", "application/vnd.slsa.provenance+json"}
)

// ReceiptFiles lists the receipt files of a pack by their path in it, in the
// order of a walk: the files at any depth under a receipts directory for which
// IsReceiptFile holds, and those there it cannot read, so that the caller fails
// on them. found reports whether the pack has such a directory at all.
//
// Every check that reads receipts uses this list.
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

// Add counts the file name, a slash-separated path in the pack, if a check may
// parse it: one under a receipts directory, one for which IsAttestationFile holds,
// and intotoProvenance with an envelope in it. It counts JSON values without
// parsing them: each is the first in its array or object, or has a comma before
// it, or is on a line of its own in a JSON lines file. A bracket or a comma in a
// string counts too.
func (s *SignedFilesSize) Add(name string, data []byte) {
	if placeUnder(strings.Split(path.Clean(name), "/"), receiptDirs) != placeInside && !IsAttestationFile(name) &&
		!(isIntotoProvenance(name) && AttestationHoldsEnvelope(name, data)) {
		return
	}
	s.bytes += int64(len(data))
	s.values += 1 + bytes.Count(data, []byte(",")) + bytes.Count(data, []byte("[")) + bytes.Count(data, []byte("{"))
	if isJSONLinesFile(name) || isIntotoProvenance(name) {
		s.values += bytes.Count(data, []byte("\n"))
	}
}

// Err says which limit the files counted so far are over, if any.
func (s *SignedFilesSize) Err() error {
	if s.bytes > MaxSignedFileBytes {
		return fmt.Errorf("the receipt and attestation files hold %d bytes, and the limit is %d (%s); export a narrower session",
			s.bytes, MaxSignedFileBytes, packfs.Bytes(MaxSignedFileBytes))
	}
	if s.values > MaxSignedFileValues {
		return fmt.Errorf("the receipt and attestation files hold up to %d JSON values, and the limit is %d; export a narrower session", s.values, MaxSignedFileValues)
	}
	return nil
}

// checkSignedFilesSize is SignedFilesSize for a pack on disk. It adds up the
// sizes before it reads a file. The check that needs a file reports one that
// cannot be listed or read.
func checkSignedFilesSize(pack *packfs.FS) error {
	files, _, _ := filesUnder(pack, receiptDirs, func(string) bool { return true })
	attestations, _, _ := filesUnder(pack, attestationDirs, func(name string) bool {
		if !isIntotoProvenance(name) {
			return IsAttestationFile(name)
		}
		found, err := attestationHoldsEnvelope(pack, name)
		return err == nil && found
	})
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
// holds or that is a DSSE envelope or a list of them. Names are compared without
// letter case: r9.JSON and Receipts/ are receipts to a reader on a file system
// that ignores case.
func IsReceiptFile(name string, data []byte) bool {
	return placeUnder(strings.Split(path.Clean(name), "/"), receiptDirs) == placeInside &&
		(isJSONFile(name) || HoldsReceipt(data) || holdsEnvelope(data))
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

// isOtherAttestation reports whether name is a file of the attestations directory
// without a JSON extension.
func isOtherAttestation(name string) bool {
	return !isJSONFile(name) && placeUnder(strings.Split(path.Clean(name), "/"), attestationDirs) == placeInside
}

// AttestationHoldsEnvelope reports whether the file name, a slash-separated path
// in a pack, is one of its attestations directory without a JSON extension in
// which a DSSE envelope stands, as envelopeSearch finds one. No check verifies
// that envelope, so the file fails its pack, except one for which
// IsUncheckedProvenance holds.
func AttestationHoldsEnvelope(name string, data []byte) bool {
	if !isOtherAttestation(name) {
		return false
	}
	search := newEnvelopeSearch()
	_, _ = search.Write(data) // never fails
	return search.found()
}

// attestationHoldsEnvelope is AttestationHoldsEnvelope for a file on disk for which
// isOtherAttestation holds, of any size: it does not keep what it reads.
func attestationHoldsEnvelope(pack *packfs.FS, name string) (bool, error) {
	file, _, err := pack.OpenRegular(name)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	search := newEnvelopeSearch()
	_, err = io.Copy(search, file)
	return search.found(), err
}

// envelopeMembers are the names of the two members that make a JSON object a DSSE
// envelope.
var envelopeMembers = [...]string{"payloadType", "signatures"}

// envelopeSearch looks for both envelopeMembers in the bytes written to it, each
// in quotes with JSON white space or nothing before a colon. It parses nothing, so
// what is around them does not matter, and a text that quotes both is a hit too.
// It reads each byte once and keeps no more of them than the longest spelling of
// a name.
type envelopeSearch struct {
	text  [len("payloadType") * len(`\u0000`)]byte // what follows the last quote
	size  int                                      // of text; more than it holds is no name
	named int                                      // the member whose name ended last, with only white space since, or -1
	seen  [len(envelopeMembers)]bool
}

func newEnvelopeSearch() *envelopeSearch {
	search := &envelopeSearch{named: -1}
	search.size = len(search.text) + 1 // no quote yet
	return search
}

func (s *envelopeSearch) found() bool { return s.seen[0] && s.seen[1] }

func (s *envelopeSearch) Write(data []byte) (int, error) {
	for i := 0; i < len(data); i++ {
		if s.named < 0 && s.size > len(s.text) {
			quote := bytes.IndexByte(data[i:], '"')
			if quote < 0 {
				break
			}
			i += quote
		}
		switch data[i] {
		case ' ', '\t', '\r', '\n':
		case ':':
			if s.named >= 0 {
				s.seen[s.named] = true
			}
			s.named = -1
		default:
			s.named = -1
		}
		switch {
		case data[i] == '"':
			// It ends one name and can begin the next.
			if s.size >= len("signatures") && s.size <= len(s.text) {
				s.named = slices.IndexFunc(envelopeMembers[:], func(member string) bool { return spells(s.text[:s.size], member) })
			}
			s.size = 0
		case s.size < len(s.text):
			s.text[s.size] = data[i]
			s.size++
		default:
			s.size = len(s.text) + 1
		}
	}
	return len(data), nil
}

// spells reports whether encoding/json binds text, what stands between the quotes
// of a JSON string, to a member name of letters: each letter in either case, or a
// character that folds to it, as itself or as a \u escape.
func spells(text []byte, member string) bool {
	for _, letter := range member {
		char, size := utf8.DecodeRune(text)
		if len(text) >= 6 && text[0] == '\\' && text[1] == 'u' {
			code, err := strconv.ParseUint(string(text[2:6]), 16, 16)
			if err != nil {
				return false
			}
			char, size = rune(code), 6
		}
		if !strings.EqualFold(string(char), string(letter)) {
			return false
		}
		text = text[size:]
	}
	return len(text) == 0
}

// SignedObjects returns the objects in a receipt or attestation file of a pack
// whose signature a check must verify, as json.Decoder.UseNumber decodes them.
// whole is the object that is the whole file, if it declares any signature.
// inner are the signed receipts at any depth inside it, or inside another
// value, in no fixed order. An object inside another value counts only when it
// says it is a receipt, because an attestation can list signatures of other
// kinds, or when DeclaresEnvelope holds for it.
//
// It looks inside a signed document too: a receipt signature covers 13 members,
// so anyone can add another receipt to a genuine one under a member it does not
// cover. The one signed object a receipt carries by design, its
// organization_runtime_decision_attestation, names the receipt_id it is about
// and is not a receipt. An object of that name with a version of a receipt is
// one.
//
// A .json file is one JSON text, and a JSON lines file has one on each line; a
// file with one line is read as a .json file. A UTF-8 byte order mark is read
// past, as eu_ai_act_profile does, and a file or line with nothing in it holds
// nothing. SignedObjects fails on a text in which it cannot be sure to have found
// every signature.
func SignedObjects(name string, data []byte) (whole map[string]any, inner []map[string]any, err error) {
	values, err := decodeFile(name, data)
	if err != nil {
		return nil, nil, err
	}
	if len(values) == 1 {
		if object, ok := values[0].(map[string]any); ok {
			if declaresSignature(object) || DeclaresEnvelope(object) {
				whole = object
			}
			return whole, receiptsInside(nil, object), nil
		}
	}
	return nil, innerReceipts(nil, values), nil
}

// decodeFile decodes each JSON text of a receipt or attestation file.
// intotoProvenance is read as one JSON text or as JSON lines, whichever it is.
func decodeFile(name string, data []byte) ([]any, error) {
	texts := [][]byte{bytes.TrimPrefix(data, utf8BOM)}
	if isJSONLinesFile(name) || isIntotoProvenance(name) && !json.Valid(texts[0]) {
		texts = bytes.Split(texts[0], []byte("\n"))
	}
	var values []any
	for _, text := range texts {
		if len(bytes.TrimSpace(text)) == 0 {
			continue
		}
		value, err := decodeJSON(text)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

// IsUncheckedProvenance reports whether the file name, a slash-separated path in
// a pack, is a build provenance that no check of a pack verifies and that does
// not fail the pack for it: a check names the file instead
// (ProvenanceNotChecked). It holds only for a file under one of provenanceFiles,
// letter case included, in which every JSON text is one DSSE envelope of one of
// provenanceTypes, or a Sigstore bundle with one as its dsseEnvelope, and
// nothing else is signed. SignedObjects finds the envelopes of any other file.
func IsUncheckedProvenance(name string, data []byte) bool {
	if !slices.Contains(provenanceFiles, path.Clean(name)) {
		return false
	}
	values, err := decodeFile(name, data)
	if err != nil || len(values) == 0 {
		return false
	}
	for _, value := range values {
		document, _ := value.(map[string]any)
		envelope := document
		if bundled, ok := document["dsseEnvelope"].(map[string]any); ok {
			envelope = bundled
		}
		if declaresSignature(document) || !isProvenanceEnvelope(envelope) {
			return false
		}
	}
	// Each text holds its envelope and no other signed object.
	return len(innerReceipts(nil, values)) == len(values)
}

// isProvenanceEnvelope reports whether an object is a DSSE envelope of one of
// provenanceTypes, with the three members of an envelope and no other.
func isProvenanceEnvelope(document map[string]any) bool {
	payloadType, _ := document["payloadType"].(string)
	_, hasPayload := document["payload"].(string)
	_, hasSignatures := document["signatures"].([]any)
	return len(document) == 3 && hasPayload && hasSignatures && slices.Contains(provenanceTypes, payloadType)
}

// ProvenanceNotChecked says which files IsUncheckedProvenance holds for, and
// that checker does not check their signatures. It is empty for no files.
func ProvenanceNotChecked(files []string, checker string) string {
	if len(files) == 0 {
		return ""
	}
	return fmt.Sprintf("build provenance is present and its signature is not checked by %s: %s", checker, strings.Join(files, ", "))
}

// innerReceipts appends the signed receipts and envelopes in a value: itself, or
// at any depth inside it.
func innerReceipts(found []map[string]any, value any) []map[string]any {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			found = innerReceipts(found, item)
		}
	case map[string]any:
		if isReceipt(value) && declaresSignature(value) || DeclaresEnvelope(value) {
			found = append(found, value)
		}
		found = receiptsInside(found, value)
	}
	return found
}

// receiptsInside appends the signed receipts and envelopes inside an object.
func receiptsInside(found []map[string]any, object map[string]any) []map[string]any {
	for name, member := range object {
		if attestation, ok := member.(map[string]any); ok && name == "organization_runtime_decision_attestation" &&
			isReceipt(object) && !hasReceiptVersion(attestation) && !declares(attestation, "receipt_version") &&
			!DeclaresEnvelope(attestation) {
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

func isIntotoProvenance(name string) bool {
	return path.Clean(name) == intotoProvenance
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

// declaresSignature reports whether an object declares a signature of its own
// or of a witness.
func declaresSignature(document map[string]any) bool {
	return declares(document, "signature", "signature_version", "witness_signatures")
}

// DeclaresOwnSignature reports whether an object has a signature or a
// signature_version, in any letter case and with any value: an empty signature
// is one that does not verify.
func DeclaresOwnSignature(document map[string]any) bool {
	return declares(document, "signature", "signature_version")
}

// DeclaresEnvelope reports whether an object has a member of a DSSE envelope
// that says something is signed, in any letter case and with any value. The
// record of a coding agent's calls is a file of such envelopes. No check of a
// pack verifies one, so each counts as a signature that was not verified, except
// in a file for which IsUncheckedProvenance holds.
func DeclaresEnvelope(document map[string]any) bool {
	return declares(document, "payloadType", "signatures")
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

// holdsEnvelope reports whether data is one JSON text that is a DSSE envelope or
// a list of them. An envelope deeper inside another document does not make the
// file one: a receipts directory also keeps the outputs of tools.
func holdsEnvelope(data []byte) bool {
	value, err := decodeJSON(bytes.TrimPrefix(data, utf8BOM))
	if err != nil {
		return false
	}
	list, isList := value.([]any)
	if !isList {
		list = []any{value}
	}
	return slices.ContainsFunc(list, func(item any) bool {
		object, _ := item.(map[string]any)
		return declares(object, "payloadType") && declares(object, "signatures")
	})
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
