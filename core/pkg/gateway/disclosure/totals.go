package disclosure

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxFileBytes   = 16 * 1024 // sandbox.read_tsv result bound
	maxRows        = 4096      // sandbox.aggregate_tsv source length also bounds its row count
	maxUnitsPerRow = 999999    // six decimal digits in the input to sandbox.aggregate_tsv
)

var errSnapshot = errors.New("cannot evaluate the authorized totals snapshot")

// Evaluate checks the mandate's lowercase SHA-256 against the bytes used by
// the parser. Only these two sentences can become a successful public result.
func (p Plan) Evaluate(expectedSHA256 string, totals []byte) (string, error) {
	if p.computation != ComputationID || len(totals) > maxFileBytes || len(expectedSHA256) != 64 {
		return "", errSnapshot
	}
	snapshot := string(totals)
	digest := sha256.Sum256([]byte(snapshot))
	if subtle.ConstantTimeCompare([]byte(expectedSHA256), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return "", errSnapshot
	}
	total, ok := sumUnits(snapshot)
	if !ok {
		return "", errSnapshot
	}
	if total >= p.threshold {
		return "Threshold reached.", nil
	}
	return "Threshold not reached.", nil
}

func sumUnits(snapshot string) (int64, bool) {
	body, ok := strings.CutPrefix(snapshot, "item\trows\tunits\n")
	if !ok || body == "" || !strings.HasSuffix(body, "\n") || !utf8.ValidString(body) {
		return 0, false
	}
	var total, rows int64
	var previous string
	for line := range strings.SplitSeq(body[:len(body)-1], "\n") {
		item, numbers, found := strings.Cut(line, "\t")
		if !found || item <= previous || utf8.RuneCountInString(item) > 64 || strings.IndexFunc(item, invalidItemRune) >= 0 {
			return 0, false
		}
		previous = item
		countText, unitsText, found := strings.Cut(numbers, "\t")
		count, okCount := decimal(countText)
		units, okUnits := decimal(unitsText)
		if !found || !okCount || !okUnits || count < 1 || count > maxRows-rows {
			return 0, false
		}
		if units > count*maxUnitsPerRow || units < -count*maxUnitsPerRow {
			return 0, false
		}
		rows += count
		total += units // magnitude bounded by maxRows * maxUnitsPerRow
	}
	return total, true
}

func invalidItemRune(r rune) bool { return r < ' ' || r == 0x7f }

// Parsing and formatting back enforces the canonical signed decimal emitted by the producer.
func decimal(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && strconv.FormatInt(n, 10) == s
}
