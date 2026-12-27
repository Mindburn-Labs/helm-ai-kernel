package page

import (
	"math/rand/v2"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// Each page shows a browser something that no page may have, in a place where a
// simple reading of the tags takes it for words.
func TestCheckPageSeesWhatHides(t *testing.T) {
	m := &Manifest{Kind: Imported, Files: []File{{Path: "loaf.png"}}}
	for place, page := range map[string]string{
		"an end of another drawing":    `<math></svg><style>HERE</style></math>`,
		"a paragraph ends the drawing": `<svg><p><style><!--</style>HERE-->`,
		"a drawing that takes HTML":    `<svg><desc><style><!--</style>HERE-->`,
		"a CDATA section":              `<svg><![CDATA[ > <a title=' ]]>HERE '>`,
		"an attribute in a noscript":   `<noscript><a title='</noscript>HERE'>`,
		"an end inside a noscript":     `<i><noscript></i><title></noscript>HERE`,
	} {
		for tag, danger := range map[string]string{
			"script": `<script>x()</script>`,
			"form":   `<form action="https://bank.example"></form>`,
			"b":      `<b><a href="javascript:x()">x</a></b>`,
			"img":    `<img src="loaf.png" onerror="x()">`,
		} {
			page := strings.Replace(page, "HERE", danger, 1)
			root, err := html.Parse(strings.NewReader(page))
			check(t, err)
			shown := false
			for node := range root.Descendants() {
				shown = shown || node.Type == html.ElementNode && node.Data == tag
			}
			if !shown {
				t.Errorf("%s: a browser does not show <%s> either: %s", place, tag, page)
			}
			if checkPageOf(m, "index.html", []byte(page)) == nil {
				t.Errorf("%s hides <%s>: %s", place, tag, page)
			}
		}
	}
}

// Whatever a browser finds in a page that passes, the check has seen. x/net/html
// builds a tree as a browser does, with scripts on and off; the pages are tags in
// any order, so that every way in and out of a drawing comes up. The danger is an
// event handler that no page may have.
func TestNothingHidesFromTheCheck(t *testing.T) {
	const danger = `<img src="loaf.png" onerror="x()">`
	pieces := strings.Fields(`<svg> <svg/> </svg> <math> <math/> </math> <g> </g> <path/> <foreignObject> </foreignObject> <foreignObject/> <desc> </desc>
		<title> </title> <mi> </mi> <mtext> </mtext> <mglyph> <malignmark> <annotation-xml> </annotation-xml> <annotation-xml/encoding="text/html">
		<style> </style> <style> </style> <xmp> </xmp> <textarea> </textarea> <noembed> </noembed> <noframes> </noframes> <noscript> </noscript> <plaintext>
		<!-- --> <![CDATA[ ]]> > <a/title=" "> <p> </p> <b> </b> <a> </a> <div> </div> <i/> <br> </br> <font> <font/color="red"> </font> <li> <h1> </h1> <button> </button> <nobr>
		<table> </table> <tr> </tr> <td> </td> <caption> </caption> <col> <select> </select> <option> </option> <input> <template> </template> <frameset> <body> </body> <html> <wbr> x`)
	m := &Manifest{Kind: Imported, Files: []File{{Path: "loaf.png"}}}
	random := rand.New(rand.NewPCG(3, 4))
	passed, held := 0, 0
	for range 400_000 {
		var body strings.Builder
		for range 2 + random.IntN(12) {
			if random.IntN(6) == 0 {
				body.WriteString(danger)
			} else {
				body.WriteString(pieces[random.IntN(len(pieces))])
			}
		}
		page := body.String()
		if checkPageOf(m, "index.html", []byte(page)) != nil {
			held++
			continue
		}
		passed++
		for _, scripts := range []bool{true, false} {
			root, err := html.ParseWithOptions(strings.NewReader(page), html.ParseOptionEnableScripting(scripts))
			check(t, err)
			for node := range root.Descendants() {
				if attributeOf(node, "onerror") != "" {
					t.Fatalf("a browser, scripts %v, runs what the check did not see: %s", scripts, page)
				}
			}
		}
	}
	if passed < 1000 || held < 1000 {
		t.Fatalf("%d pages passed and %d did not: the pages reach nothing", passed, held)
	}
	t.Logf("%d pages passed, %d did not", passed, held)
}
