package page

// quantum_posture: no key and no signature.

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// openTags are the tags that stand open and the language each is read in. Inside
// an <svg> or a <math> a <style> holds tags, a slash closes a tag and <br> stays
// open; outside, and where a drawing takes HTML, none of that is so. A check that
// takes one for the other counts wrongly, or takes for words what a browser runs.
//
// In a drawing it reads as the HTML standard does (13.2.6.5) and refuses what
// browsers mend by rules that need the whole tree. Outside it counts as the edge's
// reader does: an end closes the nearest tag of its name and all inside it, or
// nothing.
type openTags struct {
	tags     []openTag
	count    map[string]int
	drawings int // how many of tags are of a drawing
	// astray is that the edge's reader may still read a drawing where a browser is
	// out of it: it goes on in one after <svg/>, leaves one where a browser leaves
	// two at once, and takes an <svg> in a <math> for a drawing of its own. uncounted is what it may hold open from then on.
	astray    bool
	uncounted int
	// noscript is that a browser with scripts is still reading words, up to the
	// next </noscript>, whatever else ends in between.
	noscript bool
}

type openTag struct {
	name string
	atom atom.Atom
	of   atom.Atom // atom.Svg or atom.Math for a tag of a drawing, 0 for one of HTML
	html bool      // the tags inside are HTML
}

// top is the innermost open tag; with none open, the page.
func (o *openTags) top() openTag {
	if len(o.tags) == 0 {
		return openTag{html: true}
	}
	return o.tags[len(o.tags)-1]
}

func (o *openTags) push(tag openTag) {
	if o.count == nil {
		o.count = map[string]int{}
	}
	o.tags = append(o.tags, tag)
	o.count[tag.name]++
	if tag.of != 0 {
		o.drawings++
	}
}

func (o *openTags) pop() {
	last := o.top()
	o.tags = o.tags[:len(o.tags)-1]
	o.count[last.name]--
	if last.of != 0 {
		o.drawings--
	}
}

// closeTo closes tags until n are open.
func (o *openTags) closeTo(n int) {
	drawings := 0
	for len(o.tags) > n {
		if isDrawing(o.top().atom) {
			drawings++
		}
		o.pop()
	}
	o.astray = o.astray || drawings > 1
}

func isDrawing(a atom.Atom) bool { return a == atom.Svg || a == atom.Math }

// start opens a tag and reports whether what follows it is markup though its name
// says words, as in the <style> of a drawing.
func (o *openTags) start(t html.Token) (markup bool, err error) {
	in, slash := o.top(), t.Type == html.SelfClosingTagToken
	if !in.html && leavesDrawing(t) {
		n := len(o.tags)
		for n > 0 && !o.tags[n-1].html {
			n--
		}
		o.closeTo(n)
		in = o.top()
	}
	o.noscript = o.noscript || t.DataAtom == atom.Noscript
	switch {
	case !in.html && !(in.atom == atom.AnnotationXml && t.DataAtom == atom.Svg):
		// A browser reads an <svg> that stands in a drawing as one more tag of it. The
		// edge's reader enters a drawing of the other language, or a second one.
		if isDrawing(t.DataAtom) {
			o.astray = true
			if slash {
				o.uncounted++
			}
		}
		if markup = true; !slash {
			o.push(openTag{name: t.Data, atom: t.DataAtom, of: in.of, html: takesHTML(in.of, t)})
		}
	case isDrawing(t.DataAtom) && slash:
		o.astray = true
		o.uncounted++
	case isDrawing(t.DataAtom):
		o.push(openTag{name: t.Data, atom: t.DataAtom, of: t.DataAtom})
	case o.drawings > 0 && !o.staysInDrawing(t.DataAtom):
		return false, fmt.Errorf("a browser does not leave <%s> where it stands in the drawing", t.Data)
	case !voidTags[t.DataAtom]: // the slash of <div/> closes nothing
		o.push(openTag{name: t.Data, atom: t.DataAtom, html: true})
	case o.astray && !leaveDrawings[t.DataAtom]:
		o.uncounted++
	}
	return markup, o.limit(0)
}

// countWords counts what stands in a <style> and the like as open tags: astray,
// the edge's reader reads tags there.
func (o *openTags) countWords(raw []byte) error {
	tags := 0
	for i := range raw {
		if raw[i] == '<' && i+1 < len(raw) && letter(raw[i+1]) {
			tags++
		}
	}
	return o.limit(tags)
}

func (o *openTags) limit(more int) error {
	if len(o.tags)+o.uncounted+more > maxOpen {
		return fmt.Errorf("more than %d tags stand open", maxOpen)
	}
	return nil
}

func (o *openTags) end(name string) error {
	o.noscript = o.noscript && name != "noscript"
	if o.drawings == 0 {
		for o.count[name] > 0 {
			last := o.top().name
			if o.pop(); last == name {
				break
			}
		}
		return nil
	}
	// HTML in a drawing closes its tags in order, and no end reaches from a drawing
	// into the HTML around it.
	for i := len(o.tags) - 1; i == len(o.tags)-1 || i >= 0 && o.tags[i].of != 0; i-- {
		if o.tags[i].name == name {
			o.closeTo(i)
			return nil
		}
		if o.tags[i].of == 0 {
			break
		}
	}
	return fmt.Errorf("</%s> closes nothing in the drawing it stands in: close each tag in the order it was opened", name)
}

// leavesDrawing reports whether a browser ends the drawing before this tag.
func leavesDrawing(t html.Token) bool {
	if t.DataAtom != atom.Font {
		return leaveDrawings[t.DataAtom]
	}
	// SVG has a <font> of its own.
	for _, key := range []string{"color", "face", "size"} {
		if _, ok := attribute(t, key); ok {
			return true
		}
	}
	return false
}

// takesHTML reports whether a tag of a drawing holds HTML.
func takesHTML(of atom.Atom, t html.Token) bool {
	switch t.DataAtom {
	case atom.Foreignobject, atom.Desc, atom.Title:
		return of == atom.Svg
	case atom.Mi, atom.Mn, atom.Mo, atom.Ms, atom.Mtext:
		return of == atom.Math
	case atom.AnnotationXml:
		encoding, _ := attribute(t, "encoding")
		return of == atom.Math && (strings.EqualFold(encoding, "text/html") || strings.EqualFold(encoding, "application/xhtml+xml"))
	}
	return false
}

// staysInDrawing reports whether a browser leaves an HTML tag where it stands in
// the HTML of a drawing. Where it closes one by itself, the end written for that
// one closes a tag of the drawing.
func (o *openTags) staysInDrawing(a atom.Atom) bool {
	var in []atom.Atom
	for i := len(o.tags) - 1; o.tags[i].of == 0; i-- {
		if in = append(in, o.tags[i].atom); len(in) == maxDepth {
			return false
		}
	}
	slices.Reverse(in)
	return !drawnOrEmpty[a] && stays(a, in)
}

// drawnOrEmpty are the tags that a browser reads as the drawing's own though they
// stand in its HTML, and those that it closes at once though they are not in
// voidTags.
var drawnOrEmpty = atoms(atom.Mglyph, atom.Malignmark, atom.Keygen, atom.Param, atom.Basefont, atom.Bgsound)

// bothWays refuses what one reading takes for words and another for tags: a tag in
// a CDATA section, which exists only in a drawing, and an end of <noscript> inside
// something else, which ends it where scripts are on.
func (o *openTags) bothWays(token html.TokenType, raw []byte) error {
	if inside, ok := bytes.CutPrefix(raw, []byte("<![CDATA[")); ok && holdsTag(inside) {
		return errors.New("a CDATA section cannot hold a tag")
	}
	if !o.noscript {
		return nil
	}
	rest := bytes.ToLower(raw)
	if token == html.EndTagToken {
		rest = bytes.TrimPrefix(rest, []byte("</noscript"))
	}
	if bytes.Contains(rest, []byte("</noscript")) {
		return errors.New("</noscript> stands inside another tag")
	}
	return nil
}

func holdsTag(text []byte) bool {
	for i := range text {
		if text[i] == '<' && i+1 < len(text) && (letter(text[i+1]) || strings.IndexByte("!/?", text[i+1]) >= 0) {
			return true
		}
	}
	return false
}

func letter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }
