package page

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// What passes as a made page is the page a browser builds: each text stays in
// the part it was written in. x/net/html builds a tree as a browser does.
func TestAMadePageKeepsEachTextInItsPart(t *testing.T) {
	tags := strings.Fields(`a article b blockquote button caption circle col colgroup dd details div dl dt em fieldset
		figcaption figure g h2 h3 header hr i label legend li math mi nobr ol optgroup option p pre rp rt ruby select span strong summary
		svg table tbody td template text tfoot th thead tr ul`)
	// Half of the parts are ones that stand here, so that tables and lists come up.
	parts := map[string][]string{
		"table": {"caption", "colgroup", "col", "thead", "tbody", "tfoot", "tr"}, "colgroup": {"col"}, "thead": {"tr"}, "tbody": {"tr"},
		"tfoot": {"tr"}, "tr": {"td", "th"}, "ul": {"li"}, "ol": {"li"}, "dl": {"dt", "dd", "div"}, "select": {"option", "optgroup"},
		"optgroup": {"option"}, "svg": {"g", "circle", "text", "title"}, "g": {"g", "text"}, "math": {"mi"}, "ruby": {"rt", "rp"},
	}
	random := rand.New(rand.NewPCG(1, 2))
	passed := make(map[string]int)
	for range 12_000 {
		n := 0
		var body strings.Builder
		var used []string
		var write func(tag string, depth int)
		write = func(tag string, depth int) {
			n++
			used = append(used, tag)
			fmt.Fprintf(&body, `<%s data-h="n%d">`, tag, n)
			if tag == "hr" || tag == "col" {
				return
			}
			if !strings.Contains(" table tbody thead tfoot tr colgroup select optgroup ", " "+tag+" ") {
				fmt.Fprintf(&body, "in n%d", n)
			}
			for range random.IntN(3) {
				from := tags
				if parts[tag] != nil && random.IntN(4) > 0 {
					from = parts[tag]
				}
				if depth < 6 {
					write(from[random.IntN(len(from))], depth+1)
				}
			}
			fmt.Fprintf(&body, "</%s>", tag)
		}
		write(tags[random.IntN(len(tags))], 0)
		page := strings.Replace(goodPage, "</section>", body.String()+"</section>", 1)
		if checkPageOf(&Manifest{Kind: Made, Files: []File{{Path: "loaf.png"}, {Path: "about/index.html"}}}, "index.html", []byte(page)) != nil {
			continue
		}
		root, err := html.Parse(strings.NewReader(page))
		check(t, err)
		texts := 0
		for node := range root.Descendants() {
			if node.Type != html.TextNode || !strings.HasPrefix(node.Data, "in n") {
				continue
			}
			texts++
			if name := attributeOf(node.Parent, "data-h"); "in "+name != node.Data {
				t.Fatalf("a browser puts %q into %q: %s", node.Data, name, body.String())
			}
		}
		if want := strings.Count(page, "in n"); texts != want {
			t.Fatalf("a browser keeps %d of %d texts: %s", texts, want, body.String())
		}
		for _, tag := range used {
			passed[tag]++
		}
	}
	for _, tag := range tags {
		if passed[tag] == 0 {
			t.Errorf("no page with <%s> passed", tag)
		}
	}
	t.Log(passed)
}

func attributeOf(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}
