// Package web is the demo's page: plain files, nothing to build, nothing from
// another site.
package web

import "embed"

// Files is the page and everything it loads.
//
//go:embed *.html *.css *.js *.svg *.woff2
var Files embed.FS
