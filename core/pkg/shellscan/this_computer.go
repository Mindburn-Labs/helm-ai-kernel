package shellscan

import (
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// This file says which server is this computer. Only a proof counts:
//
//   - a name that always means this computer: localhost, what ends in
//     .localhost or .test (RFC 6761), and what Docker or OrbStack answer for
//     themselves (.docker.internal, .orb.local). host.docker.internal is the
//     computer that a container runs on: this one, as the container runs here.
//     A container elsewhere is started with a command that is judged as one
//     that runs elsewhere (kubectl exec, fly ssh console);
//   - an IP address of the loopback, or 0.0.0.0 and ::, read as an address: a
//     name that only begins with 127. is a name;
//   - a socket, which is a path, but not one of Cloud SQL;
//   - a name without a dot that a compose file of the project gives to one of
//     its services, unless it says prod or live.
//
// Every other name can be anywhere. That holds for one without a dot too,
// because a computer looks it up in the domain of its network. An address that
// two programs read differently has to be here in each of the readings.

// liveName is a name without a dot that says it is no neighbour in a compose file.
var liveName = regexp.MustCompile(`(?:^|[-_])(?:prod|production|live)(?:[-_]|$)`)

// reservedName is a name that is kept for examples.
var reservedName = regexp.MustCompile(`(?i)(?:^|\.)(?:example|invalid|test|example\.(?:com|org|net))$`)

// onThisComputer reports a host that is this computer wherever it is named.
func onThisComputer(host string) bool {
	host = strings.ToLower(host)
	if inner, bracketed := strings.CutPrefix(host, "["); bracketed {
		host = strings.TrimSuffix(inner, "]")
	}
	if strings.HasPrefix(host, "/") {
		return !strings.HasPrefix(path.Clean(host), "/cloudsql")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().IsLoopback() || address.IsUnspecified()
	}
	if strings.ContainsAny(host, " \t\r\n,;:/@$<(") {
		return false
	}
	return host == "localhost" || slices.ContainsFunc([]string{".localhost", ".test", ".docker.internal", ".orb.local"}, func(end string) bool {
		return strings.HasSuffix(host, end)
	})
}

// isHere reports a host that is proven to be this computer, or a neighbour that
// a compose file of the project names.
func (d *databaseCall) isHere(host string) bool {
	if onThisComputer(host) {
		return true
	}
	if host == "" || strings.ContainsAny(host, ".:/ $<") || liveName.MatchString(strings.ToLower(host)) {
		return false
	}
	return d.c.neighbours()[strings.ToLower(host)]
}

// serverName matches what can be the name or the address of a server, or a socket.
var serverName = regexp.MustCompile(`^(?:[\w-]+(?:\.[\w-]+)*\.?|\[?[0-9A-Fa-f.:]+(?:%\w+)?\]?|/[\w./:-]*)$`)

// whose is a host as a reason shows it, and nothing that is no plain name: it
// can be a part of a password. A bare name says why it does not count.
func whose(host string) string {
	if host != "" && host != atRunTime && !serverName.MatchString(host) {
		return unreadServer
	}
	if host == "" || strings.ContainsAny(host, ".:/ $<") {
		return host
	}
	return host + " (a name without a dot can be any computer in the network, and no compose file of this project names it as a service)"
}

// composeFiles matches the names that compose reads, and the usual ones beside
// them, as docker-compose.dev.yml.
var composeFiles = regexp.MustCompile(`^(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$`)

const maxComposeFiles = 12

// neighbours are the names that the compose files of the project give to their
// services. They are looked for once in a folder, and up to its repository.
func (c *collector) neighbours() map[string]bool {
	if c.cwd == "" || c.cwdUnknown || c.remote || c.work.closed {
		return nil
	}
	look := c.work.databaseLook()
	if names, ok := look.neighbours[c.cwd]; ok {
		return names
	}
	names, left := map[string]bool{}, maxComposeFiles
	dir := c.cwd
	for range 8 {
		for _, folder := range []string{dir, path.Join(dir, ".devcontainer"), path.Join(dir, "docker")} {
			entries, _ := os.ReadDir(folder)
			for _, entry := range entries {
				if left == 0 || !composeFiles.MatchString(entry.Name()) {
					continue
				}
				left--
				if content, problem := c.work.readScript(path.Join(folder, entry.Name()), maxScriptBytes); problem == "" && c.work.spend(len(content)) {
					addServices(names, content)
				}
			}
		}
		if _, err := c.work.stat(path.Join(dir, ".git")); err == nil || dir == path.Dir(dir) {
			break
		}
		dir = path.Dir(dir)
	}
	if look.neighbours == nil {
		look.neighbours = map[string]map[string]bool{}
	}
	look.neighbours[c.cwd] = names
	return names
}

// addServices puts the names in that a compose file gives to its services.
func addServices(names map[string]bool, content []byte) {
	var file struct {
		Services map[string]struct {
			ContainerName string    `yaml:"container_name"`
			Hostname      string    `yaml:"hostname"`
			Networks      yaml.Node `yaml:"networks"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal(content, &file) != nil {
		return // what cannot be read names nobody
	}
	for name, service := range file.Services {
		given := []string{name, service.ContainerName, service.Hostname}
		var networks map[string]struct {
			Aliases []string `yaml:"aliases"`
		}
		if service.Networks.Kind == yaml.MappingNode && service.Networks.Decode(&networks) == nil {
			for _, network := range networks {
				given = append(given, network.Aliases...)
			}
		}
		for _, name := range given {
			if name != "" {
				names[strings.ToLower(name)] = true
			}
		}
	}
}

// firstElsewhere is the first of the hosts that is not here, or else the first
// that says anything.
func firstElsewhere(hosts []string, here func(string) bool) string {
	hosts = slices.DeleteFunc(hosts, func(host string) bool { return host == "" })
	if len(hosts) == 0 {
		return ""
	}
	return hosts[max(slices.IndexFunc(hosts, func(host string) bool { return !here(host) }), 0)]
}

// unreadServer stands for a server that HELM cannot read out of an address. What
// stood there can be a part of a password, so no reason shows it.
const unreadServer = "a server that the Kernel cannot read out of its address"

// inBrackets matches "tcp(db:3306)" and "unix(/run/mysql.sock)", as the MySQL
// driver of Go writes a server.
var inBrackets = regexp.MustCompile(`^(?:tcp[46]?|unix)\(([^()]*)\)`)

// serverWords are the words behind the ";" of a SQL Server address that name a
// server too, without their blanks.
var serverWords = names("servername server datasource addr address networkaddress")

// addressServer is the server an address names, "" for none, and what stands
// after its "?". Programs disagree on where the server ends and what "@", "?"
// and "#" before it mean, and on whether "?host=" replaces it, so every reading
// counts and the one that leads elsewhere wins.
func addressServer(address string, here func(string) bool) (string, url.Values) {
	scheme, rest, _ := strings.Cut(address, "://")
	var hosts, said []string
	odd := false
	add := func(place string) {
		if match := inBrackets.FindStringSubmatch(place); match != nil {
			place = match[1]
		} else if strings.HasPrefix(place, "unix(") {
			return // cut at a "/" of the path; the whole one is read as well
		} else {
			place = upTo(place, "/?#")
		}
		var parts []string
		for part := range strings.SplitSeq(place, ",") {
			if strings.Contains(part, "@") || badPort.MatchString(part) && !strings.Contains(part, hiddenPart) {
				odd = true // no program can take it for a server
			} else {
				parts = append(parts, part)
			}
		}
		host := serverIn(strings.Join(parts, ","), here)
		if plain, err := url.PathUnescape(host); err == nil {
			host = plain
		}
		if host != "" && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	// sqlserver://db:1433;database=shop;password=... An "@" behind the ";" is a
	// part of the password.
	place, words, more := strings.Cut(rest, ";")
	if more && (strings.HasSuffix(scheme, "sqlserver") || strings.HasSuffix(scheme, "mssql")) && !strings.Contains(place, "@") {
		rest, odd = place, place == ""
		for word := range strings.SplitSeq(words, ";") {
			name, value, _ := strings.Cut(word, "=")
			if contains(serverWords, strings.ToLower(strings.ReplaceAll(name, " ", ""))) {
				said = append(said, serverIn(strings.TrimSpace(value), here))
			}
		}
	}
	// A password may hold a "/", so the last "@" before the "?" counts as well.
	whole, _, _ := strings.Cut(rest, "?")
	for _, authority := range []string{whole, upTo(rest, "/"), upTo(rest, "/?#")} {
		add(authority[strings.LastIndexByte(authority, '@')+1:])
		if _, after, ok := strings.Cut(authority, "@"); ok {
			add(after)
		}
	}
	_, after, _ := strings.Cut(rest, "?")
	after, _, _ = strings.Cut(after, "#")
	query, _ := url.ParseQuery(after)
	for _, name := range []string{"hostaddr", "host"} {
		for _, value := range query[name] {
			said = append(said, serverIn(value, here))
		}
	}
	host := firstElsewhere(slices.Concat(hosts, said), here)
	switch {
	case host == "" && odd:
		return unreadServer, query
	case host == "", here(host), len(hosts) < 2, slices.Contains(said, host), strings.Contains(host, hiddenPart):
		return host, query
	}
	// The readings differ, and only behind the last "@" of all stands no password.
	if last := upTo(rest[strings.LastIndexByte(rest, '@')+1:], "/?#"); serverIn(last, here) != host {
		return unreadServer, query
	}
	return host, query
}

// badPort matches a server with a port that is none, as a password leaves it.
var badPort = regexp.MustCompile(`^[^\[\]:]*:[^:]*[^0-9:]`)

// upTo is the text before the first of the marks.
func upTo(text, marks string) string {
	if at := strings.IndexAny(text, marks); at >= 0 {
		return text[:at]
	}
	return text
}
