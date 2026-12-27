package page

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// What the edge can serve (app-helm-console, edge/README.md). It refuses a page
// over one of these, so it is refused here.
const (
	maxPage  = 2 << 20
	maxOpen  = 10_000 // tags still open at one time; the edge's reader stops at about 17,000
	maxDepth = 500    // tags inside one another on a made page; a browser stops at 512
)

// AIMark is the machine-readable word that a page was made by AI: a meta tag of
// this name with this content, IPTC's term for it.
const (
	AIMarkName    = "digitalSourceType"
	AIMarkContent = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
)

var (
	schemeForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	nameForm   = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
	fromForm   = regexp.MustCompile(`^offer\.[A-Za-z0-9_-]{1,128}\.(?:price|name)$`)
	doForm     = regexp.MustCompile(`^(?:buy:[A-Za-z0-9_-]{1,128}|(?:book|ask|give|file)(?::[A-Za-z0-9_-]{1,128})?)$`)
)

// checkPage says why the edge or a visitor could not take this page of a
// release, or nil. It holds every page to the edge's limits, to no script and no
// form of its own, to links that lead somewhere, and to showing only files of its
// release. A page HELM made is held to helm.page.v1 as well.
//
// It reads the page tag by tag and builds no tree. A few unclosed tags make a
// parser repeat them in every paragraph, so 80 KB can become gigabytes of nodes.
// Where a browser would still read the page differently, the edge's content policy
// is what stops a script.
func checkPage(files map[string]bool, kind, name string, raw []byte) error {
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	switch {
	case len(raw) > maxPage:
		return errors.New("a page can be at most 2 MiB")
	case !utf8.Valid(raw):
		return errors.New("a page must be UTF-8")
	}
	var made *outline
	if kind == Made {
		if head := raw[:min(len(raw), 2048)]; !bytes.Contains(head, []byte(":root")) || !bytes.Contains(head, []byte("--h-")) {
			return errors.New("the colors and type are not set as --h- values on :root in the first 2 KB")
		}
		made = &outline{names: map[string]bool{}}
	}
	var open openTags
	choosing := false // in a <select>
	z := html.NewTokenizer(bytes.NewReader(raw))
	z.AllowCDATA(true) // so that one is seen: outside a drawing it is a comment, up to its first >
	for {
		token := z.Next()
		if token == html.ErrorToken {
			if err := z.Err(); !errors.Is(err, io.EOF) {
				return fmt.Errorf("the page cannot be read: %w", err)
			}
			return made.end()
		}
		if err := open.bothWays(token, z.Raw()); err != nil {
			return err
		}
		t := z.Token()
		switch token {
		case html.StartTagToken, html.SelfClosingTagToken:
			if err := checkInert(t); err != nil {
				return err
			}
			if err := checkLinks(files, name, t); err != nil {
				return err
			}
			drawing := open.drawings > 0
			markup, err := open.start(t)
			if err != nil {
				return err
			}
			// A browser that drops one of these from a <select> reads on in it, so the
			// edge's reader gives up on the page.
			if choosing && words[t.DataAtom] {
				return fmt.Errorf("a <select> cannot hold <%s>", t.Data)
			}
			if err := made.start(t, drawing); err != nil {
				return err
			}
			choosing = choosing || t.DataAtom == atom.Select
			// Without scripts a <noscript> holds tags, and they count.
			if markup || t.DataAtom == atom.Noscript {
				z.NextIsNotRawText()
			}
		case html.EndTagToken:
			if err := open.end(t.Data); err != nil {
				return err
			}
			choosing = choosing && t.DataAtom != atom.Select
			if err := made.close(t); err != nil {
				return err
			}
		case html.TextToken:
			if err := open.countWords(z.Raw()); err != nil {
				return err
			}
			if err := made.text(t); err != nil {
				return err
			}
		}
	}
}

// words are the tags that hold words up to their own end, whatever stands in them.
var words = atoms(atom.Style, atom.Xmp, atom.Title, atom.Noembed, atom.Noframes, atom.Noscript, atom.Plaintext)

// checkInert refuses what would run code or send a visitor's words elsewhere.
// The edge blocks both too; a page that needs them would be a broken page.
func checkInert(t html.Token) error {
	switch t.DataAtom {
	case atom.Script:
		// Structured data is read, never run.
		if kind, _ := attribute(t, "type"); mediaType(kind) != "application/ld+json" {
			return errors.New("a page cannot hold a script")
		}
	case atom.Iframe, atom.Frame, atom.Frameset, atom.Object, atom.Embed, atom.Applet, atom.Base:
		return fmt.Errorf("a page cannot hold <%s>", t.Data)
	case atom.Form:
		return errors.New("a page has no form of its own: mark the button with data-h-do")
	case atom.Meta:
		if kind, _ := attribute(t, "http-equiv"); strings.EqualFold(strings.TrimSpace(kind), "refresh") {
			return errors.New("a page cannot send its reader on by itself")
		}
	}
	// SVG can give a tag another link after the page has loaded.
	if t.Data == "animate" || t.Data == "set" {
		changes, _ := attribute(t, "attributename")
		if changes = strings.ToLower(strings.TrimSpace(changes)); changes == "href" || strings.HasSuffix(changes, ":href") {
			return errors.New("a page cannot change a link by an animation")
		}
	}
	for _, a := range t.Attr {
		if strings.HasPrefix(a.Key, "on") || a.Key == "ping" {
			return fmt.Errorf("a page cannot use the %s attribute", a.Key)
		}
	}
	return nil
}

// checkLinks refuses a link inside the site that leads to no file of the
// release, a picture or a style from elsewhere, and every scheme but the ones a
// page needs.
func checkLinks(files map[string]bool, name string, t html.Token) error {
	for _, a := range t.Attr {
		links, loads := []string{a.Val}, true
		switch a.Key {
		case "src", "poster":
		case "href", "xlink:href":
			loads = t.DataAtom != atom.A && t.DataAtom != atom.Area && (t.DataAtom != atom.Link || linkLoads(t))
		case "srcset", "imagesrcset":
			links = candidates(a.Val)
		default:
			continue
		}
		for _, link := range links {
			if err := checkLink(files, name, link, loads); err != nil {
				return err
			}
		}
	}
	return nil
}

// linkLoads reports whether a <link> brings a file into the page, as a style
// sheet does, and is not only a word about it, as a canonical address is.
func linkLoads(t html.Token) bool {
	rel, _ := attribute(t, "rel")
	return slices.ContainsFunc(strings.Fields(strings.ToLower(rel)), func(word string) bool {
		return slices.Contains([]string{"stylesheet", "icon", "apple-touch-icon", "mask-icon", "manifest", "preload", "modulepreload", "prefetch"}, word)
	})
}

// candidates are the addresses of a srcset. A comma ends one only at its end or
// after its width, so an address can hold commas.
func candidates(srcset string) (links []string) {
	const space = " \t\n\f\r"
	for {
		srcset = strings.TrimLeft(srcset, space+",")
		if srcset == "" {
			return links
		}
		end := strings.IndexAny(srcset, space)
		if end < 0 {
			end = len(srcset)
		}
		link := strings.TrimRight(srcset[:end], ",")
		links = append(links, link)
		if srcset = srcset[end:]; len(link) == end {
			_, srcset, _ = strings.Cut(srcset, ",")
		}
	}
}

// lineBreaks are what a browser takes out of an address.
var lineBreaks = strings.NewReplacer("\t", "", "\n", "", "\r", "")

func checkLink(files map[string]bool, name, link string, loads bool) error {
	link = lineBreaks.Replace(strings.TrimSpace(link))
	scheme := strings.ToLower(schemeForm.FindString(link))
	switch scheme {
	case "":
		if !strings.HasPrefix(link, "//") {
			return checkFile(files, name, link)
		}
	case "data:":
		if kind := strings.ToLower(link[len(scheme):]); strings.HasPrefix(kind, "image/") || strings.HasPrefix(kind, "font/") {
			return nil
		}
		return errors.New("a page cannot link to data: unless it is a picture or a font")
	case "https:", "http:", "mailto:", "tel:", "sms:":
	default:
		return fmt.Errorf("a page cannot link to %s", scheme)
	}
	if loads {
		return fmt.Errorf("%q comes from elsewhere, and a page shows only files of its release", excerpt(link))
	}
	return nil
}

func checkFile(files map[string]bool, name, link string) error {
	link, _, _ = strings.Cut(link, "#")
	link, _, _ = strings.Cut(link, "?")
	if link == "" || strings.HasPrefix(link, "/~h/") {
		return nil
	}
	file, err := url.PathUnescape(link)
	if err != nil {
		return fmt.Errorf("the link %q cannot be read", excerpt(link))
	}
	if !strings.HasPrefix(file, "/") {
		file = path.Join(path.Dir(name), file)
	}
	// The edge serves a directory's index.html, with or without the slash.
	file = strings.Trim(path.Clean("/"+file), "/")
	if !files[file] && !files[path.Join(file, "index.html")] {
		return fmt.Errorf("the link %q leads to no file of the release", excerpt(link))
	}
	return nil
}

func attribute(t html.Token, key string) (string, bool) {
	for _, a := range t.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

func excerpt(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if runes := []rune(text); len(runes) > 40 {
		return string(runes[:40]) + "…"
	}
	return text
}
