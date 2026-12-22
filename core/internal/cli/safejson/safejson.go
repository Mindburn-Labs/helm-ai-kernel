// Package safejson makes encoded JSON safe to print on a terminal.
package safejson

import (
	"bytes"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Escape returns the JSON text data with DEL and every character above ASCII
// that unicode.IsPrint does not count as printable written as a \u escape. The
// value a JSON reader decodes is the same. That includes spaces other than the
// ASCII one and the joiners inside some emoji and words. U+FFFD, which prints,
// is escaped too.
//
// encoding/json escapes the control characters below U+0020 and leaves the
// rest: DEL, the C1 controls (U+009B starts a control sequence as ESC [ does)
// and the format characters that reorder or hide text. A command that prints a
// value read from a receipt or a pack would send them to the terminal.
//
// Outside its strings JSON is ASCII, so each character replaced here is inside
// a string, where a \u escape is allowed. A byte that is not UTF-8, which
// encoding/json copies out of a json.RawMessage, becomes \ufffd, as it does in
// a string the encoder writes.
func Escape(data []byte) []byte {
	if !bytes.ContainsFunc(data, hidden) {
		return data
	}
	out := make([]byte, 0, len(data)+len(data)/8)
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, `\ufffd`...)
		case !hidden(r):
			out = append(out, data[:size]...)
		case r > 0xffff:
			// JSON spells a character above U+FFFF as a surrogate pair.
			r -= 0x10000
			out = fmt.Appendf(out, `\u%04x\u%04x`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		data = data[size:]
	}
	return out
}

// hidden reports whether r must be escaped. U+FFFD is included so that a byte
// that is not UTF-8, which reads as U+FFFD, is not passed over.
func hidden(r rune) bool {
	return r == utf8.RuneError || (r >= 0x7f && !unicode.IsPrint(r))
}
