package page

// quantum_posture: reads records under classical Ed25519 keys made from fixed test
// seeds.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

// The same bytes stand in the page edge's own contract test
// (app-helm-console, edge/test/contracts.test.ts): what the gateway writes is
// what the edge believes.
func TestTheEdgeAndTheGatewayReadTheSameRecord(t *testing.T) {
	const (
		publicKey = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
		payload   = "eyJzaXRlIjoib3JnXzEiLCJyZWxlYXNlIjoiYWJjIiwiYXR0ZW1wdCI6ImExIn0="
		signature = "pmrFMQfd1j7GjbGqHpieFaSfwPWgWWu8OG1fSDL4Q0FKq3lq6MOAchlYXaMKjhXvdlpM0fDTdi7U4AVrkZ95Bw=="
	)
	keys := testKeys(t)
	if got := base64.StdEncoding.EncodeToString(keys.trusted[0]); got != publicKey {
		t.Fatalf("public key %s", got)
	}
	record := []byte(`{"payloadType":"helm.live.v1","payload":"` + payload + `","signatures":[{"keyid":"gateway","sig":"` + signature + `"}]}`)
	got, ok := open[live](keys, liveType, record)
	if !ok || got != (live{Site: "org_1", Release: "abc", Attempt: "a1"}) {
		t.Fatalf("got %+v, %v", got, ok)
	}
	if _, ok := open[host](keys, hostType, record); ok {
		t.Fatal("a live record passed for a host record")
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	check(t, err)
	made, err := keys.signer.Sign(nil, dsse.PAE(liveType, raw), crypto.Hash(0))
	check(t, err)
	if base64.StdEncoding.EncodeToString(made) != signature {
		t.Fatal("the gateway signs other bytes than the edge verifies")
	}

	envelope, _, err := keys.seal(hostType, host{Host: "a.example", Site: "s", Name: "a", Attempt: "1"})
	check(t, err)
	var form struct {
		PayloadType, Payload string
		Signatures           []struct{ Sig string }
	}
	check(t, json.Unmarshal(envelope, &form))
	if form.PayloadType != hostType || len(form.Signatures) != 1 || form.Signatures[0].Sig == "" {
		t.Fatalf("the envelope is not in the form the edge reads: %s", envelope)
	}
}

// A page signed with a key the edge does not know is a page nobody sees.
func TestTheSigningKeyMustBeOneTheEdgeTrusts(t *testing.T) {
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("\x02", ed25519.SeedSize))).Public().(ed25519.PublicKey)
	ours := testKeys(t).trusted[0]
	for name, trusted := range map[string][]ed25519.PublicKey{"no key": nil, "another key": {other}} {
		if _, err := NewKeys(seed, trusted); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// While a key is replaced, what the old one signed still counts.
	before := testKeys(t)
	after, err := NewKeys([]byte(strings.Repeat("\x02", ed25519.SeedSize)), []ed25519.PublicKey{other, ours})
	check(t, err)
	record, _, err := before.seal(liveType, live{Site: "s", Release: "r", Attempt: "1"})
	check(t, err)
	if _, ok := open[live](after, liveType, record); !ok {
		t.Fatal("the new key forgot the live page")
	}
	if _, ok := open[live](before, liveType, mustSealWith(t, after)); ok {
		t.Fatal("an unknown key was believed")
	}
}

func TestARecordIsBelievedOnlyAsItWasSigned(t *testing.T) {
	keys := testKeys(t)
	record := mustSealWith(t, keys)
	if _, ok := open[live](keys, liveType, record); !ok {
		t.Fatal("the gateway's own record was not believed")
	}
	var envelope dsse.Envelope
	check(t, json.Unmarshal(record, &envelope))
	payload, err := envelope.DecodeB64Payload()
	check(t, err)
	changed := envelope
	changed.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(payload, []byte(`"site":"s"`), []byte(`"site":"t"`), 1))
	renamed := envelope
	renamed.PayloadType = hostType
	for name, other := range map[string]dsse.Envelope{"a changed payload": changed, "another type on the outside": renamed} {
		raw, err := json.Marshal(other)
		check(t, err)
		if _, ok := open[live](keys, liveType, raw); ok {
			t.Errorf("%s was believed", name)
		}
	}
}

// checkPageOf checks one page of the release that m names, as checkRelease does.
func checkPageOf(m *Manifest, name string, raw []byte) error {
	return checkPage(m.paths(), m.Kind, name, raw)
}

// A parser repeats unclosed tags in every paragraph: 80 KB of this were 1.4 GiB.
func TestCheckPageTakesAsLongAsThePage(t *testing.T) {
	var page strings.Builder
	for i := range 480 {
		fmt.Fprintf(&page, "<b x%d>", i)
	}
	page.WriteString(strings.Repeat("<p>x</p>", (maxPage-page.Len())/8))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	check(t, checkPageOf(&Manifest{Kind: Imported}, "index.html", []byte(page.String())))
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 256<<20 {
		t.Fatalf("a page of 2 MiB took %d MiB", used>>20)
	}
}

func TestCheckPageCountsTheTagsLeftOpen(t *testing.T) {
	const many = 4 * maxOpen
	const ( // what the refusal says
		open  = "tags stand open"
		moved = "a browser does not leave <i> where it stands in the drawing"
		stray = "</svg> closes nothing in the drawing it stands in"
	)
	for page, want := range map[string]string{
		strings.Repeat("<p>x", maxOpen):                               "",
		strings.Repeat("<p>x", maxOpen+1):                             open,
		strings.Repeat("<p>x</p><br>", 3*maxOpen):                     "",
		strings.Repeat("</p>", 9) + strings.Repeat("<p>x", maxOpen+1): open,
		strings.Repeat("<i>x</b>", maxOpen+1):                         open,
		strings.Repeat("<i/>", maxOpen+1):                             open,
		"<svg>" + strings.Repeat("<g/>", 2*maxOpen) + "</svg>":        "",
		strings.Repeat("<ul><li>x<li>y</ul>", maxOpen):                "",

		// A drawing reads the same tags by other rules, and so does the HTML in it.
		"<svg>" + strings.Repeat("<wbr>", many) + "</svg>":                               open,
		"<svg>" + strings.Repeat("<input>", many) + "</svg>":                             open,
		"<svg><p>" + strings.Repeat("<i/>", many):                                        open,
		"<svg><foreignObject>" + strings.Repeat("<i/>", many) + "</foreignObject></svg>": moved,
		"<svg><desc>" + strings.Repeat("<i/>", many) + "</desc></svg>":                   moved,
		"<svg><title>" + strings.Repeat("<i/>", many) + "</title></svg>":                 moved,
		"<math><mtext>" + strings.Repeat("<i/>", many) + "</mtext></math>":               moved,
		"<math></svg><style>" + strings.Repeat("<i>", many) + "</style></math>":          stray,
		strings.Repeat("<svg/>"+strings.Repeat("<i>", maxOpen-1000)+"</svg>", 5):         open,
		strings.Repeat("<svg/>", many):                                                   open,
		"<svg/><style>" + strings.Repeat("<i>", 9*maxOpen/10) + "</style>":               "",
		// Here the edge's reader is still in a drawing when a browser is not.
		"<svg/><style>" + strings.Repeat("<i>", many) + "</style>":                                       open,
		"<svg/>" + strings.Repeat("<wbr>", many):                                                         open,
		"<svg><math></svg>" + strings.Repeat("<wbr>", many):                                              open,
		"<svg><math><p></p>" + strings.Repeat("<wbr>", many):                                             open,
		"<svg><svg/><br>" + strings.Repeat("<wbr>", many):                                                open,
		"<math><svg/><b><mi></mi>" + strings.Repeat("<wbr>", many):                                       open,
		"<math><font><svg/><mtext>" + strings.Repeat("<input>", many):                                    open,
		`<math><svg><annotation-xml encoding="text/html"><b>` + strings.Repeat("<input>", many):          open,
		`<svg><path/><annotation-xml encoding="text/html"><math><title>` + strings.Repeat("<wbr>", many): open,
		strings.Repeat("<svg><svg><path/></svg></svg><br>", maxOpen):                                     "",
		"<svg></svg>" + strings.Repeat("<wbr>", many):                                                    "",
		"<svg><style>" + strings.Repeat("<i>x</i>", many) + "</style></svg>":                             "", // each closed
		strings.Repeat("<svg><desc><p>x<br></p></desc><path/></svg>", maxOpen):                           "",
		"<math>" + strings.Repeat("<mi>x</mi><mo>+</mo>", many) + "</math>":                              "",
	} {
		err := checkPageOf(&Manifest{Kind: Imported}, "index.html", []byte(page))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%.40s… of %d bytes: %v, want %q", page, len(page), err, want)
		}
	}
}

func mustSealWith(t *testing.T, keys *Keys) []byte {
	t.Helper()
	record, _, err := keys.seal(liveType, live{Site: "s", Release: "r", Attempt: "1"})
	check(t, err)
	return record
}

func TestCheckPage(t *testing.T) {
	files := []File{{Path: "index.html"}, {Path: "about/index.html"}, {Path: "loaf.png"}, {Path: "a b.png"}}
	replace := func(old, with string) string {
		if !strings.Contains(goodPage, old) {
			t.Fatalf("the page has no %q", old)
		}
		return strings.Replace(goodPage, old, with, 1)
	}
	put := func(part string) string { return replace("</section>", part+"</section>") }
	const either, madeOnly = "either", "made only"
	for name, c := range map[string]struct{ page, kind, words string }{
		"a good page":                        {goodPage, either, ""},
		"structured data":                    {put(`<script type="application/ld+json">{}</script>`), either, ""},
		"links that lead on":                 {put(`<a data-h="x" href="https://a.example"></a><a href="mailto:a@b.example"></a><a href="?q=1"></a><a href="about"></a><a href="/a%20b.png"></a><a href="/~h/ask"></a><img data-h="y" srcset="loaf.png 1x, /loaf.png 2x">`), either, ""},
		"a script":                           {put(`<script>x()</script>`), either, "script"},
		"a script by its type":               {put(`<script type="module">x()</script>`), either, "script"},
		"a script in a drawing":              {put(`<svg data-h="s"><script>x()</script></svg>`), either, "script"},
		"an event handler":                   {put(`<img data-h="x" src="loaf.png" onerror="x()">`), either, "onerror"},
		"a script link":                      {put(`<a data-h="x" href="javascript:x()">x</a>`), either, "javascript"},
		"a hidden script link":               {put(`<a data-h="x" href="java&#10;script:x()">x</a>`), either, "javascript"},
		"a script in the style of a drawing": {put(`<svg data-h="s"><style><img src="loaf.png" onerror="x()"></style></svg>`), either, "onerror"},
		"a script behind noscript":           {put(`<noscript><img src="loaf.png" onerror="x()"></noscript>`), either, "onerror"},
		"addresses with commas":              {put(`<img data-h="x" src="loaf.png" srcset="data:image/png;base64,AAAA 1x, loaf.png 2x,a%20b.png">`), either, ""},
		"a broken picture behind a comma":    {put(`<img data-h="x" srcset="loaf.png, big.png 2x">`), either, `"big.png" leads to no file`},
		"a picture with line breaks":         {put("<img data-h=\"x\" src=\"data:image/png;base64,AA\nAA\">"), either, ""},
		"an address a browser forgives":      {put(`<a data-h="x" href="https://shop.example/100%">x</a>`), either, ""},
		"an address nobody can read":         {put(`<a data-h="x" href="/100%">x</a>`), either, "cannot be read"},
		"a word about the page":              {replace("<title>", `<link rel="canonical" href="https://mara.example/"><title>`), either, ""},
		"a picture from elsewhere":           {put(`<img data-h="x" src="https://a.example/x.png">`), either, "comes from elsewhere"},
		"a picture from another host":        {put(`<img data-h="x" src="//a.example/x.png">`), either, "comes from elsewhere"},
		"a style from elsewhere":             {replace("<title>", `<link rel="preload stylesheet" href="https://a.example/x.css"><title>`), either, "comes from elsewhere"},
		"a link by an animation":             {put(`<svg data-h="s"><a href="/"><animate attributeName="href" to="javascript:x()"/><path d="M0 0"/></a></svg>`), either, "by an animation"},
		"a picture by a set":                 {put(`<svg data-h="s"><image href="loaf.png"><set attributeName=" XLink:href " to="https://a.example/x.png"/></image></svg>`), either, "by an animation"},
		"a circle that grows":                {put(`<svg data-h="s"><circle r="1"><animate attributeName="r" to="2" dur="1s"/></circle></svg>`), either, ""},
		"a drawing from elsewhere":           {put(`<svg data-h="s"><use xlink:href="https://a.example/x.svg#a"/></svg>`), either, "comes from elsewhere"},
		"a drawing":                          {put(`<svg data-h="s" viewBox="0 0 1 1"><title>Loaf</title><path d="M0 0"/><g><circle r="1"/></g></svg>`), either, ""},
		"tags without an end":                {put(`<p data-h="x">One<br>two</p><hr>`), either, ""},
		"a tag nobody closes":                {put(`<div data-h="x">`), madeOnly, "</section> does not close <div>"},
		"a page that stops":                  {strings.TrimSuffix(goodPage, "</body></html>"), madeOnly, "<body> is not closed"},
		"a slash that closes nothing":        {put(`<div data-h="x"/>`), madeOnly, "</section> does not close <div>"},
		"an end of nothing":                  {goodPage + "</div>", madeOnly, "</div> does not close <>"},
		"a style in another section":         {replace("</body>", `<section data-h="two"><p data-h="two.a">x</p></section></body>`), madeOnly, "<style>"},
		"a page inside a link":               {put(`<a data-h="x" href="data:text/html,x">x</a>`), either, "data"},
		"a frame":                            {put(`<iframe src="https://bank.example"></iframe>`), either, "iframe"},
		"another base":                       {replace("<title>", `<base href="https://bank.example/"><title>`), either, "base"},
		"a form":                             {put(`<form action="https://bank.example"><input name="password"></form>`), either, "form"},
		"a refresh":                          {replace("<title>", `<meta http-equiv=" Refresh" content="0;url=https://bank.example"><title>`), either, "send its reader on"},
		"a ping":                             {put(`<a data-h="x" ping="https://a.example" href="/">x</a>`), either, "ping"},
		"a broken link":                      {put(`<a data-h="x" href="menu.html">Menu</a>`), either, `"menu.html" leads to no file`},
		"a broken picture":                   {put(`<img data-h="x" srcset="loaf.png 1x, big.png 2x">`), either, `"big.png" leads to no file`},
		"no UTF-8":                           {put("\xff"), either, "UTF-8"},
		"over 2 MiB":                         {put(strings.Repeat(" ", maxPage)), either, "2 MiB"},
		"a long catalogue":                   {put(strings.Repeat(`<b data-h-from="offer.a.price"></b>`, 2*maxOpen)), either, ""},
		"no language":                        {replace(` lang="en"`, ""), madeOnly, "language"},
		"no direction":                       {replace(` dir="ltr"`, ""), madeOnly, "direction"},
		"no look of its own":                 {strings.ReplaceAll(goodPage, "--h-", "--x-"), madeOnly, "first 2 KB"},
		"no word that AI made it":            {replace("trainedAlgorithmicMedia", "digitalCapture"), madeOnly, "AI made it"},
		"a section with no style":            {replace("<style>h1{font-size:4rem}</style>", ""), madeOnly, "<style> of its own"},
		"a section with no name":             {replace(`<section data-h="hero">`, "<section>"), madeOnly, "each section"},
		"a text with no name":                {put("<p>Made with love</p>"), madeOnly, `"Made with love" has no data-h name`},
		"a picture with no name":             {put(`<img src="loaf.png">`), madeOnly, "each picture"},
		"one name twice":                     {put(`<p data-h="hero.title">x</p>`), madeOnly, "two parts"},
		"a name that is no name":             {put(`<p data-h="Hero title">x</p>`), madeOnly, "is not a data-h name"},
		"a fact of nothing":                  {put(`<i data-h-from="offer.loaf.stock"></i>`), madeOnly, "names no fact"},
		"an act of nothing":                  {put(`<a data-h="x" data-h-do="login">x</a>`), madeOnly, "is nothing a link"},
		"buying nothing":                     {put(`<a data-h="x" data-h-do="buy">x</a>`), madeOnly, "is nothing a link"},
		"an act on a paragraph":              {put(`<p data-h="x" data-h-do="ask">x</p>`), madeOnly, "is nothing a link"},
		"an ordinary page": {put(`<header><nav><ul><li><a data-h="n" href="#hero">Top</a></li></ul></nav></header><div><a data-h="c" href="about/"><div><h3>Rye</h3><p>Dark</p></div></a></div>
			<table data-h="t"><tr><th>Day</th></tr><tr><td><p>Friday</p></td></tr></table><dl data-h="d"><div><dt>Open</dt><dd>9 to 5</dd></div></dl><details data-h="q"><summary>Where?</summary><p>Here</p></details>
			<label data-h="l">Size <select><option>Big</option></select></label><button data-h="b" data-h-do="ask"><span>Ask</span></button>`), either, ""},
		"a mark before the page":            {"\ufeff" + goodPage, either, ""},
		"a list in a paragraph":             {put(`<p data-h="x"><ul><li>One</li></ul></p>`), madeOnly, "moves <ul> out of where it stands, in <p>"},
		"a list deep in a paragraph":        {put(`<p data-h="x"><b><ul><li>One</li></ul></b></p>`), madeOnly, "moves <ul>"},
		"a heading in a heading":            {put(`<h2 data-h="x">One<h3>Two</h3></h2>`), madeOnly, "moves <h3>"},
		"a paragraph in a table":            {put(`<table data-h="x"><p>One</p></table>`), madeOnly, "moves <p>"},
		"a text in a table":                 {put(`<table data-h="x">One</table>`), madeOnly, `"One" has no data-h name`},
		"a button in a button":              {put(`<button data-h="x"><b><button>One</button></b></button>`), madeOnly, "moves <button>"},
		"an item in an item":                {put(`<ul data-h="x"><li>One<b><li>Two</li></b></li></ul>`), madeOnly, "moves <li>"},
		"a paragraph in a drawing":          {put(`<svg data-h="x"><g><p>One</p></g></svg>`), madeOnly, "moves <p>"},
		"a second body":                     {put(`<body data-h="x">One</body>`), madeOnly, "moves <body>"},
		"a text before the body":            {strings.Replace(replace("<html ", `<html data-h="x" `), "</head>", "</head>Loose", 1), madeOnly, `"Loose" has no data-h name`},
		"a style only in the inner section": {replace("<style>h1{font-size:4rem}</style>", `<section data-h="in"><style>p{margin:0}</style></section>`), madeOnly, "<style> of its own"},
		"tags 501 deep":                     {put(strings.Repeat("<div>", 498) + strings.Repeat("</div>", 498)), madeOnly, "inside one another"},
		"a style in a list of choices":      {put(`<select><style></style></select>`), either, "cannot hold <style>"},
		"a noscript in a list of choices":   {put(`<select><noscript>x</noscript></select>`), either, "cannot hold <noscript>"},
		"a list of choices in a drawing":    {put(`<svg data-h="s"><select><title>x</title></select></svg>`), either, "cannot hold <title>"},
		"a set of frames":                   {put(`<frameset></frameset>`), either, "frameset"},
		"a fact still missing":              {put(`<p data-h="x" data-h-missing>Address?</p>`), madeOnly, "waits for a fact"},
	} {
		for _, kind := range []string{Made, Imported} {
			err := checkPageOf(&Manifest{Kind: kind, Files: files}, "index.html", []byte(c.page))
			switch wrong := c.words != "" && (c.kind == either || kind == Made); {
			case wrong && (err == nil || !strings.Contains(err.Error(), c.words)):
				t.Errorf("%s, %s: got %v, want %q", name, kind, err, c.words)
			case !wrong && err != nil:
				t.Errorf("%s, %s: %v", name, kind, err)
			}
		}
	}
}
