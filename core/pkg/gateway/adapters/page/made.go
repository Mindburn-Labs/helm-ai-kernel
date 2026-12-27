package page

// quantum_posture: no key and no signature.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// outline holds a page HELM made to helm.page.v1: what makes one part changeable
// without touching another, and what the record fills in. It follows the page tag
// by tag, so every tag must be closed in the order it was opened. That is also
// what lets a part be cut out by its bytes. A nil outline takes any page.
type outline struct {
	open             []part
	names            map[string]bool
	declared, marked bool
}

// part is an open tag.
type part struct {
	tag   string
	atom  atom.Atom
	named bool // a text here belongs to a name
	style bool // a <style> is inside
}

func atoms(list ...atom.Atom) map[atom.Atom]bool {
	set := make(map[atom.Atom]bool, len(list))
	for _, a := range list {
		set[a] = true
	}
	return set
}

var (
	headings  = atoms(atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6)
	headParts = atoms(atom.Title, atom.Meta, atom.Link, atom.Style, atom.Script, atom.Noscript, atom.Template)
	// The parts of a table stand in their own places and nowhere else.
	rows = map[atom.Atom]map[atom.Atom]bool{
		atom.Table:    atoms(atom.Caption, atom.Colgroup, atom.Col, atom.Thead, atom.Tbody, atom.Tfoot, atom.Tr),
		atom.Colgroup: atoms(atom.Col),
		atom.Thead:    atoms(atom.Tr), atom.Tbody: atoms(atom.Tr), atom.Tfoot: atoms(atom.Tr),
		atom.Tr: atoms(atom.Td, atom.Th),
	}
	tables     = atoms(atom.Table, atom.Colgroup, atom.Thead, atom.Tbody, atom.Tfoot, atom.Tr)
	tableParts = atoms(atom.Caption, atom.Colgroup, atom.Col, atom.Thead, atom.Tbody, atom.Tfoot, atom.Tr, atom.Td, atom.Th)
	// drawnTexts take words only: a tag in one is read as if no drawing were there.
	drawnTexts = atoms(atom.Foreignobject, atom.Desc, atom.Title, atom.Mi, atom.Mn, atom.Mo, atom.Ms, atom.Mtext, atom.AnnotationXml)
	// leaveDrawings end the <svg> or <math> they stand in.
	leaveDrawings = atoms(atom.B, atom.Big, atom.Blockquote, atom.Body, atom.Br, atom.Center, atom.Code, atom.Dd, atom.Div,
		atom.Dl, atom.Dt, atom.Em, atom.Embed, atom.Font, atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6, atom.Head,
		atom.Hr, atom.I, atom.Img, atom.Li, atom.Listing, atom.Menu, atom.Meta, atom.Nobr, atom.Ol, atom.P, atom.Pre,
		atom.Ruby, atom.S, atom.Small, atom.Span, atom.Strong, atom.Strike, atom.Sub, atom.Sup, atom.Table, atom.Tt,
		atom.U, atom.Ul, atom.Var)
	// blocks end a paragraph that is open.
	blocks = atoms(atom.Address, atom.Article, atom.Aside, atom.Blockquote, atom.Center, atom.Dd, atom.Details, atom.Dialog,
		atom.Dir, atom.Div, atom.Dl, atom.Dt, atom.Fieldset, atom.Figcaption, atom.Figure, atom.Footer, atom.H1, atom.H2, atom.H3,
		atom.H4, atom.H5, atom.H6, atom.Header, atom.Hgroup, atom.Hr, atom.Li, atom.Listing, atom.Main, atom.Menu, atom.Nav,
		atom.Ol, atom.P, atom.Plaintext, atom.Pre, atom.Section, atom.Summary, atom.Table, atom.Ul, atom.Xmp)
)

// stays reports whether a browser leaves this tag where it stands in the page.
func (o *outline) stays(a atom.Atom, drawing bool) bool {
	parent := o.top().atom
	switch {
	case drawing:
		return !leaveDrawings[a] && !drawnTexts[parent]
	case len(o.open) == 0:
		return a == atom.Html
	}
	in := make([]atom.Atom, len(o.open))
	for i, p := range o.open {
		in[i] = p.atom
	}
	return stays(a, in)
}

// stays reports whether a browser leaves an HTML tag where it stands, inside the
// tags of in, the innermost last. It closes a paragraph before a list and moves a
// paragraph out of a table, and then a text lies outside the name it was written
// in.
func stays(a atom.Atom, in []atom.Atom) bool {
	var parent atom.Atom
	if len(in) > 0 {
		parent = in[len(in)-1]
	}
	switch {
	case parent == atom.Html:
		return a == atom.Head || a == atom.Body
	case parent == atom.Head:
		return headParts[a]
	case a == atom.Html, a == atom.Head, a == atom.Body, a == atom.Frameset, a == atom.Image:
		return false
	case parent == atom.Select, parent == atom.Optgroup:
		return a == atom.Option || a == atom.Optgroup && parent == atom.Select
	case parent == atom.Option:
		return false
	case tables[parent]:
		return rows[parent][a] || a == atom.Style || a == atom.Script || a == atom.Template
	case tableParts[a], headings[a] && headings[parent]:
		return false
	case blocks[a] && within(in, atom.P, atom.Button, atom.Td, atom.Th, atom.Caption, atom.Template):
		return false
	case a == atom.A, a == atom.Button, a == atom.Nobr:
		return !within(in, a, atom.Td, atom.Th, atom.Caption, atom.Template)
	case a == atom.Li:
		return parent == atom.Ul || parent == atom.Ol || parent == atom.Menu
	case a == atom.Rb, a == atom.Rp, a == atom.Rt, a == atom.Rtc:
		return parent == atom.Ruby
	case a == atom.Dt, a == atom.Dd:
		return parent == atom.Dl || parent == atom.Div && len(in) > 1 && in[len(in)-2] == atom.Dl
	}
	return true
}

// within reports whether a tag is open, looking no further out than an end.
func within(in []atom.Atom, a atom.Atom, ends ...atom.Atom) bool {
	for _, tag := range slices.Backward(in) {
		if tag == a {
			return true
		}
		if slices.Contains(ends, tag) {
			return false
		}
	}
	return false
}

// voidTags have no end.
var voidTags = map[atom.Atom]bool{
	atom.Area: true, atom.Base: true, atom.Br: true, atom.Col: true, atom.Embed: true, atom.Hr: true, atom.Img: true,
	atom.Input: true, atom.Link: true, atom.Meta: true, atom.Source: true, atom.Track: true, atom.Wbr: true,
}

func (o *outline) start(t html.Token, drawing bool) error {
	if o == nil {
		return nil
	}
	name, hasName := attribute(t, "data-h")
	switch {
	case hasName && !nameForm.MatchString(name):
		return fmt.Errorf("%q is not a data-h name", excerpt(name))
	case hasName && o.names[name]:
		return fmt.Errorf("two parts have the data-h name %q", name)
	case hasName:
		o.names[name] = true
	}
	if from, ok := attribute(t, "data-h-from"); ok && !fromForm.MatchString(from) {
		return fmt.Errorf("data-h-from=%q names no fact of an offer", excerpt(from))
	}
	if do, ok := attribute(t, "data-h-do"); ok && (!doForm.MatchString(do) || t.DataAtom != atom.A && t.DataAtom != atom.Button) {
		return fmt.Errorf("data-h-do=%q is nothing a link or a button can do", excerpt(do))
	}
	if _, ok := attribute(t, "data-h-missing"); ok {
		return errors.New("the page still waits for a fact from the owner")
	}

	if !o.stays(t.DataAtom, drawing) {
		return fmt.Errorf("a browser moves <%s> out of where it stands, in <%s>", t.Data, o.top().tag)
	}
	if len(o.open) == maxDepth {
		return fmt.Errorf("more than %d tags stand inside one another", maxDepth)
	}
	here := part{tag: t.Data, atom: t.DataAtom, named: hasName || o.top().named}
	switch t.DataAtom {
	case atom.Html:
		here.named = false
		language, _ := attribute(t, "lang")
		direction, _ := attribute(t, "dir")
		o.declared = language != "" && (direction == "ltr" || direction == "rtl")
	case atom.Meta:
		key, _ := attribute(t, "name")
		value, _ := attribute(t, "content")
		o.marked = o.marked || key == AIMarkName && value == AIMarkContent
	case atom.Section, atom.Main, atom.Body:
		// Its name covers the part, not each text in it.
		here.named = false
		if t.DataAtom == atom.Section && !hasName {
			return errors.New("each section needs a data-h name and a <style> of its own")
		}
	case atom.Head:
		here.named = false
	case atom.Title, atom.Style, atom.Script, atom.Noscript, atom.Template:
		// Never shown as text of the page.
		here.named, here.style = true, t.DataAtom == atom.Style
	case atom.Img, atom.Video, atom.Svg:
		if !here.named {
			return errors.New("each picture needs a data-h name")
		}
	}
	// In a drawing a slash closes a tag, and nothing else does; outside, <br> needs neither.
	if drawing && t.Type != html.SelfClosingTagToken || !drawing && !voidTags[t.DataAtom] {
		o.open = append(o.open, here)
	}
	return nil
}

func (o *outline) close(t html.Token) error {
	if o == nil {
		return nil
	}
	closed := o.top()
	if closed.tag != t.Data {
		return fmt.Errorf("</%s> does not close <%s>: close each tag in the order it was opened", t.Data, closed.tag)
	}
	if t.DataAtom == atom.Section && !closed.style {
		return errors.New("each section needs a data-h name and a <style> of its own")
	}
	o.open = o.open[:len(o.open)-1]
	if len(o.open) > 0 && closed.style && t.DataAtom != atom.Section {
		o.open[len(o.open)-1].style = true
	}
	return nil
}

func (o *outline) text(t html.Token) error {
	if o == nil || strings.TrimSpace(t.Data) == "" {
		return nil
	}
	if in := o.top(); !in.named || tables[in.atom] {
		return fmt.Errorf("the text %q has no data-h name", excerpt(t.Data))
	}
	return nil
}

func (o *outline) end() error {
	switch {
	case o == nil:
		return nil
	case len(o.open) > 0:
		return fmt.Errorf("<%s> is not closed", o.top().tag)
	case !o.declared:
		return errors.New("the page does not say its language and direction on <html>")
	case !o.marked:
		return errors.New("the page does not carry the mark that AI made it")
	}
	return nil
}

func (o *outline) top() part {
	if len(o.open) == 0 {
		return part{}
	}
	return o.open[len(o.open)-1]
}
