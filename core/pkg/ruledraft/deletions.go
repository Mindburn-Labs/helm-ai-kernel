package ruledraft

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
)

// What a person wants to keep says how an agent would delete it. A volume at a
// hosting service goes by the service's program or by a call to its address,
// never by rm, so a sentence about one gets no rule about files. A thing that
// stands in no list here is asked about.

// thing is what a service keeps for a person.
type thing string

const (
	volume   thing = "volume"
	bucket   thing = "bucket"
	database thing = "database"
	server   thing = "server"
	cluster  thing = "cluster"
	image    thing = "image"
	other    thing = "" // a project, an app, or whatever else a service keeps
)

// things are read in this order; a sentence can name several.
var things = []struct {
	says *regexp.Regexp
	name thing
	ways []callrules.Match // when the sentence names no service
	note string
}{
	{noun(`volumes?|persistent disks?`), volume, []callrules.Match{
		both(all("docker", "volume"), "rm", "remove", "prune"), both(all("podman", "volume"), "rm", "remove", "prune"),
		both(all("docker", "compose", "down"), "-v", "--volumes"), both(all("docker-compose", "down"), "-v", "--volumes"), all("docker", "prune", "--volumes*"),
		both(all("railway", "volume"), "delete", "remove", "rm"), both(all("fly", "vol*"), "destroy", "delete", "rm", "remove"), both(all("flyctl", "vol*"), "destroy", "delete", "rm", "remove"),
		both(all("kubectl", "delete"), "pvc*", "pv*", "persistentvolume*"), all("aws", "delete-volume"), all("gcloud", "disks", "delete"), all("az", "disk", "delete"),
		both(all("doctl", "volume*"), "delete*", "rm", "d"), oneOf("curl", "*volumeDelete*", "*deleteVolume*"), all("curl", "*DELETE", "*/volumes*"),
	}, ""},
	{noun(`(?:s3 |gcs |r2 |storage )?buckets?`), bucket, []callrules.Match{
		oneOf("aws", "rb", "rm", "delete-bucket", "delete-object*"), oneOf("gsutil", "rb", "rm"), both(all("gcloud", "storage"), "delete", "rm"),
		oneOf("s3cmd", "rb", "del", "rm"), oneOf("mc", "rb", "rm"), oneOf("rclone", "purge", "delete", "deletefile", "rmdir", "rmdirs"),
		both(all("az", "storage"), "delete", "delete-batch"), all("wrangler", "r2", "delete"), both(all("railway", "bucket"), "delete", "remove", "rm"),
		oneOf("curl", "*isDeleted*", "*deleteBucket*"), all("curl", "*DELETE", "*/buckets*"),
	}, ""},
	{noun(`databases?|tables?|rows?|records?|schemas?|collections?`), database, []callrules.Match{
		all("psql"), all("mysql"), all("sqlite3"), all("mongosh"), all("redis-cli"), all("dropdb"), oneOf("curl", "*databaseDelete*", "*deleteDatabase*"), all("curl", "*DELETE", "*/databases*"),
	}, "It covers reading a database with these programs as well."},
	{noun(`(?:virtual )?(?:servers?|machines?|instances?|vms?|droplets?)|infrastructure`), server, []callrules.Match{
		all("terraform", "destroy"), all("pulumi", "destroy"), all("aws", "terminate-instances"), both(all("gcloud", "instances"), "delete"), both(all("az", "vm"), "delete"),
		both(all("doctl", "droplet*"), "delete*", "rm", "d"), both(all("hcloud", "server"), "delete"), oneOf("fly", "destroy"), oneOf("flyctl", "destroy"),
		both(all("curl", "*DELETE"), "*/servers*", "*/droplets*", "*/machines*", "*/instances*"),
	}, ""},
	{noun(`clusters?|namespaces?|pods?|deployments?`), cluster, []callrules.Match{
		all("kubectl", "delete"), oneOf("helm", "uninstall", "delete"), all("eksctl", "delete"), all("aws", "delete-cluster"), both(all("gcloud", "clusters"), "delete"),
		both(all("az", "aks"), "delete"), both(all("doctl", "cluster"), "delete*", "rm", "d"), all("terraform", "destroy"), all("curl", "*DELETE", "*/clusters*"),
	}, ""},
	{noun(`(?:container )?images?|containers?`), image, []callrules.Match{
		oneOf("docker", "rm", "rmi", "remove", "prune"), oneOf("podman", "rm", "rmi", "remove", "prune"),
	}, ""},
}

// service is a company, or a program, that keeps such things, and how they go
// there.
type service struct {
	says     *regexp.Regexp
	name     string
	programs []string
	words    []string // of its programs, for a thing that has none of its own
	own      map[thing][]callrules.Match
	hosts    []string
	// sends holds what a request that deletes has in it where the method DELETE
	// does not say so: the name of a GraphQL mutation. Behind an @ stands a file
	// that curl sends, and no rule reads it.
	sends map[thing][]string
}

// serviceAt is a service at the word of the sentence that names it.
type serviceAt struct {
	service
	place int
}

var services = []service{
	{noun(`railway`), "Railway", []string{"railway"}, nil, // railway api sends any mutation, also from a file or a pipe
		map[thing][]callrules.Match{volume: {both(all("", "volume"), "delete", "remove", "rm"), all("", "api")}, bucket: {both(all("", "bucket"), "delete", "remove", "rm"), all("", "api")},
			other: {oneOf("", "delete", "remove", "rm", "down", "api")}},
		[]string{"backboard.railway.com", "backboard.railway.app"},
		map[thing][]string{volume: {"*volumeDelete*", "*@*"}, bucket: {"*isDeleted*", "*@*"}, other: {"*Delete*", "*deploymentRemove*", "*@*"}}},
	{noun(`fly(?:\.io)?`), "Fly", []string{"fly", "flyctl"}, []string{"destroy", "delete", "remove", "rm"},
		map[thing][]callrules.Match{volume: {both(all("", "vol*"), "destroy", "delete", "remove", "rm"), both(all("", "v"), "destroy", "delete", "remove", "rm")}}, []string{"api.machines.dev", "api.fly.io"},
		map[thing][]string{volume: {"*DELETE"}, other: {"*DELETE", "*deleteAddOn*"}}},
	{noun(`render`), "Render", []string{"render"}, []string{"delete*"}, nil, []string{"api.render.com"}, nil},
	{noun(`heroku`), "Heroku", []string{"heroku"}, []string{"*destroy*", "*delete*", "*remove*", "*reset*"}, nil, []string{"api.heroku.com"}, nil},
	{noun(`digital ?ocean`), "DigitalOcean", []string{"doctl"}, []string{"delete*", "del", "rm", "d"},
		map[thing][]callrules.Match{volume: {both(all("", "volume*"), "delete*", "rm", "d")}, server: {both(all("", "droplet*"), "delete*", "del", "rm", "d")}}, []string{"api.digitalocean.com"}, nil},
	{noun(`hetzner`), "Hetzner", []string{"hcloud"}, []string{"delete"},
		map[thing][]callrules.Match{volume: {all("", "volume", "delete")}, server: {all("", "server", "delete")}}, []string{"api.hetzner.cloud", "api.hetzner.com"}, nil},
	{noun(`aws|amazon|s3|ec2|rds`), "AWS", []string{"aws"}, []string{"delete-*", "terminate-*", "remove-*", "rb", "rm"},
		map[thing][]callrules.Match{volume: {all("", "delete-volume")}, bucket: {oneOf("", "rb", "rm", "delete-bucket", "delete-object*")},
			server: {all("", "terminate-instances")}, database: {oneOf("", "delete-db-*", "delete-table")}}, []string{"*.amazonaws.com"}, nil},
	{noun(`google cloud|gcp|gcloud`), "Google Cloud", []string{"gcloud"}, []string{"delete", "rm"},
		map[thing][]callrules.Match{volume: {all("", "disks", "delete")}, bucket: {both(all("", "storage"), "delete", "rm"), oneOf("gsutil", "rb", "rm")}}, []string{"*.googleapis.com"}, nil},
	{noun(`azure`), "Azure", []string{"az"}, []string{"delete", "delete-batch", "purge"},
		map[thing][]callrules.Match{volume: {all("", "disk", "delete")}, bucket: {both(all("", "storage"), "delete", "delete-batch")}}, []string{"management.azure.com", "*.core.windows.net"}, nil},
	{noun(`supabase`), "Supabase", []string{"supabase"}, []string{"delete", "rm", "reset"}, nil, []string{"api.supabase.com", "*.supabase.co"}, nil},
	{noun(`neon`), "Neon", []string{"neonctl", "neon"}, []string{"delete", "rm", "reset"}, nil, []string{"console.neon.tech"}, nil},
	{noun(`planetscale`), "PlanetScale", []string{"pscale"}, []string{"delete", "rm"}, nil, []string{"api.planetscale.com"}, nil},
	{noun(`vercel`), "Vercel", []string{"vercel"}, []string{"remove", "rm", "delete*", "del", "empty-store"}, nil, []string{"api.vercel.com"}, nil},
	{noun(`netlify`), "Netlify", []string{"netlify"}, []string{"*delete*"}, nil, []string{"api.netlify.com"}, nil},
	{noun(`cloudflare|r2|d1`), "Cloudflare", []string{"wrangler", "cf", "cloudflare"}, []string{"*delete*"},
		map[thing][]callrules.Match{bucket: {both(all("", "r2"), "delete")}}, []string{"api.cloudflare.com"}, nil},
	{noun(`stripe`), "Stripe", []string{"stripe"}, []string{"delete"}, nil, []string{"api.stripe.com"}, nil},
	{noun(`github`), "GitHub", []string{"gh"}, []string{"delete*", "remove", "*DELETE"}, nil, []string{"api.github.com"}, nil},
	{noun(`gitlab`), "GitLab", []string{"glab"}, []string{"delete", "remove", "*DELETE"}, nil, []string{"gitlab.com"}, nil},
	{noun(`docker|podman`), "Docker", []string{"docker", "podman"}, []string{"rm", "rmi", "remove", "prune"},
		map[thing][]callrules.Match{volume: {both(all("", "volume"), "rm", "remove", "prune"), both(all("", "compose", "down"), "-v", "--volumes"), all("", "prune", "--volumes*")}, image: {oneOf("", "rm", "rmi", "remove", "prune")}}, nil, nil},
	{noun(`kubernetes|k8s|kubectl`), "Kubernetes", []string{"kubectl"}, []string{"delete"},
		map[thing][]callrules.Match{volume: {both(all("", "delete"), "pvc*", "pv*", "persistentvolume*")}, cluster: {all("", "delete")}}, nil, nil},
}

func noun(words string) *regexp.Regexp {
	return regexp.MustCompile(` (?:(?:a|an|the|any|all|every|my|our|your|old|whole|production|staging|live) )*(?:` + words + `) `)
}

// both adds words of which one has to be there to words that all have to.
func both(m callrules.Match, args ...string) callrules.Match {
	m.ArgsAny = args
	return m
}

// ways are the calls that delete a thing at the service. wider says that they
// delete other things as well.
func (v service) ways(what thing) (ways []callrules.Match, wider bool) {
	own := v.own[what]
	if wider = own == nil || what == other; own == nil {
		if own = v.own[other]; own == nil {
			own = []callrules.Match{oneOf("", v.words...)}
		}
	}
	for _, match := range own {
		if match.Program != "" {
			ways = append(ways, match)
			continue
		}
		for _, program := range v.programs {
			match.Program = program
			ways = append(ways, match)
		}
	}
	if len(v.hosts) == 0 {
		return ways, wider
	}
	call := callrules.Match{Program: "curl", ArgsAny: []string{"*DELETE"}, Hosts: v.hosts}
	if v.sends != nil {
		names, ok := v.sends[what]
		if !ok {
			names = v.sends[other]
		}
		call.ArgsAny = names
	}
	ways = append(ways, call)
	for _, program := range []string{"wget", "python3", "python", "node"} {
		ways = append(ways, callrules.Match{Program: program, Hosts: v.hosts}) // the call does not always say what they send
	}
	return append(ways, callrules.Match{Tool: "mcp__*" + strings.ToLower(strings.ReplaceAll(v.name, " ", "*")) + "*delete*"}), wider
}

var fileWays = []callrules.Match{all("rm"), all("rmdir"), all("find", "-delete"), all("git", "clean")}

var (
	deleting = phrase(`(?:delet|remov|eras|wip|purg)(?:e|es|ed|ing)|destroy(?:s|ed|ing)?|drop(?:s|ped|ping)?|empt(?:y|ies|ied|ying)|truncat(?:e|es|ed|ing)|terminat(?:e|es|ed|ing)`)
	// certainly are the ones of these words that have no other sense.
	certainly = phrase(`(?:delet|remov|eras|wip|purg)(?:e|es|ed|ing)|destroy(?:s|ed|ing)?`)
	// alongside are words for all that a service keeps. Without the name of one
	// they can as well be a folder on this computer.
	alongside = noun(`projects?|apps?|applications?|services?|sites?|websites?|environments?|stacks?|anything|everything|data|resources?|things?|stuff`)
	// fileThings are what people call the files they keep.
	fileThings = words(`file files folder folders directory directories document documents docs photo photos picture pictures image images video videos note notes spreadsheet spreadsheets
		presentation presentations download downloads desktop script scripts log logs disk trash song songs music book books pdf pdfs cache caches`)
	folderWords = words(`folder folders directory directories dir file files`)
	// manyThings can be files or anything else, and awayThings are no files here.
	manyThings = words(`data backup backups`)
	// recordThings are what a business keeps in a database or at a service.
	recordThings = words(`customer customers client clients user users member members account accounts order orders invoice invoices subscription subscriptions
		payment payments product products contact contacts booking bookings`)
	awayThings   = words(`production prod staging live`)
	descriptions = words(`old new important private personal own other local remote big large real existing unused temporary whole entire single more`)
)

// services finds the services that a sentence names behind what is deleted, and
// takes their names.
func (s *sentence) services() []serviceAt {
	verb := deleting.FindStringIndex(s.text())
	if verb == nil {
		return nil
	}
	var found []serviceAt
	for _, service := range services {
		at := service.says.FindStringIndex(s.text())
		if at == nil || at[0] < verb[1]-1 || s.isFolderAfter(at[1]) {
			continue
		}
		next := strings.Count(s.text()[:at[1]-1], " ")
		s.use(s.text()[at[0]:at[1]])
		found = append(found, serviceAt{service, next - 1})
		if next < len(s.tokens) && fileThings[s.tokens[next].word] {
			s.tokens[next].used = true // "the docker cache" is no file
		}
	}
	return found
}

// deletions reads what a clause wants to keep, when that is no file. again is
// true when the clause goes on from one that deletes: "a volume or a bucket".
func (s *sentence) deletions(at []serviceAt, again, exact bool) (found bool) {
	text := s.text()
	verb := deleting.FindStringIndex(text)
	if verb == nil && !again || s.namesFile() {
		return false
	}
	if verb != nil {
		// In "run git remote remove origin" the word is one of the command.
		before := s.tokens[:strings.Count(text[:verb[0]+1], " ")-1]
		for _, t := range slices.Backward(before) {
			if plainWords[t.word] || t.used {
				break
			}
			if knownPrograms[t.word] || s.isProgram(t.word) {
				return false
			}
		}
	}
	take := func(what thing, ways []callrules.Match, note string) {
		found = true
		if exact {
			s.question = "Name the command that agents may run, like `railway volume delete`."
			return
		}
		// In "from Stripe or the database" the second one is not at Stripe.
		if !slices.ContainsFunc(at, func(v serviceAt) bool { return v.place >= s.start }) {
			s.any = append(s.any, ways...)
			s.note(note)
		}
		for _, service := range at {
			ways, wider := service.ways(what)
			if s.any = append(s.any, ways...); wider {
				s.note("It covers every delete on " + service.name + ".")
			}
		}
	}
	for _, thing := range things {
		for first := true; ; first = false {
			words := thing.says.FindStringIndex(s.text())
			if words == nil || s.isFolderAfter(words[1]) || thing.name == image && len(at) == 0 && !strings.Contains(s.text()[words[0]:words[1]], "container") {
				break // images without the name of a program are pictures
			}
			named := s.text()[words[0]:words[1]]
			if before := strings.Count(s.text()[:words[0]+1], " ") - 2; before >= 0 && fileThings[s.tokens[before].word] && !joins(s.tokens[before]) {
				s.tokens[before].used = true // "the photos database" is its name
			}
			if s.use(named); first {
				take(thing.name, thing.ways, thing.note)
			}
		}
	}
	if !found && len(at) > 0 && verb != nil {
		take(other, nil, "")
	}
	if found {
		if verb != nil {
			s.use(text[verb[0]:verb[1]])
		}
		s.use(alongside.FindString(s.text()))
		s.whole = true
		if !exact && s.saysFiles() { // "files on the server"
			s.any = append(s.any, fileWays...)
		}
	}
	return found
}

// isFolderAfter says that the word at a place of the text is folder or file:
// "the volumes folder".
func (s *sentence) isFolderAfter(at int) bool {
	next, _, _ := strings.Cut(s.text()[at:], " ")
	return folderWords[next]
}

// saysFiles says that the clause has a word for files that nothing else took.
func (s *sentence) saysFiles() bool {
	return slices.ContainsFunc(s.tokens, func(t *token) bool { return !t.used && !t.quoted && fileThings[t.word] })
}

// deleted reads a clause that deletes and names nothing HELM knows a command
// for. It is about files when it says so, or names nothing. Anything else is
// asked about: a rule about files would not keep it. on is true when the clause
// goes on from one that deletes something else: "a volume or files".
func (s *sentence) deleted(on bool) {
	verb := certainly.FindStringIndex(s.text())
	if verb == nil {
		if on && len(s.any) == 0 && (s.namesFile() || s.saysFiles()) {
			s.any, s.whole = append(s.any, fileWays...), true
		}
		return
	}
	after := s.tokens[strings.Count(s.text()[:verb[1]-1], " "):]
	s.use(s.text()[verb[0]:verb[1]])
	file := s.namesFile()
	away := slices.IndexFunc(after, func(t *token) bool { return !t.used && awayThings[t.word] })
	var unknown []string
	for i, t := range after {
		if file {
			break
		}
		if many := t.word == "anything" || t.word == "everything"; !t.used && (fileThings[t.word] || i > 0 && folderWords[t.word] || many && away < 0) {
			file, s.whole = true, true
			break
		}
		name := !t.used && !t.quoted && !plainWords[t.word] && !descriptions[t.word] && !asideWords[t.word] && agentNames[t.word] == ""
		if name {
			unknown = append(unknown, t.text)
		} else if len(unknown) > 0 {
			break
		}
	}
	// "customers", "user accounts" or "customer data", and not "data" alone.
	records := slices.ContainsFunc(unknown, func(word string) bool { return recordThings[strings.ToLower(word)] }) &&
		!slices.ContainsFunc(unknown, func(word string) bool {
			return !recordThings[strings.ToLower(word)] && !manyThings[strings.ToLower(word)]
		})
	switch many := len(unknown) == 1 && manyThings[strings.ToLower(unknown[0])]; {
	case (records || many) && s.saysFiles(): // "our customers in files"
		s.any, s.whole = append(s.any, fileWays...), true
	case file || len(unknown) == 0 && len(s.any) == 0:
		s.any = append(s.any, fileWays...)
	case len(s.any) > 0: // the act or the program that is named
		s.narrow(fileWays)
	default:
		name := strings.Join(unknown, " ")
		s.lost = name
		switch what := strings.ToLower(name); {
		case manyThings[what]:
			s.question = "“" + name + "” can be files, a database, a volume or a bucket. Say which."
		case records:
			s.question = "“" + name + "” can be in a database, at a service like Stripe, or in files. Say which."
		case awayThings[what]:
			s.question = "Say what agents must not delete in “" + name + "”: a database, a volume, a bucket or files."
		default:
			s.question = "The Kernel knows no command that deletes “" + name + "”. Name the command, the address or the folder."
		}
	}
}

// namesFile says that the clause names a file or a folder by its name.
func (s *sentence) namesFile() bool {
	for i, t := range s.tokens {
		if t.used || t.quoted {
			continue
		}
		if strings.Contains(t.text, "/") && !strings.Contains(t.text, "://") || filePattern.MatchString(t.text) && strings.Trim(t.text, "*.") != "" && !commonDomains[t.word[strings.LastIndexByte(t.word, '.')+1:]] {
			return true
		}
		if _, home := s.home(i); home > 0 {
			return true
		}
		if knownFolders[t.word] {
			return true
		}
		if i > 0 && folderWords[t.word] && t.word != "file" && t.word != "files" && !plainWords[s.tokens[i-1].word] {
			return true
		}
	}
	return false
}

// home finds the home folder at a place of the sentence and gives its name in a
// rule and how many words it takes.
func (s *sentence) home(i int) (name string, words int) {
	t := s.tokens[i]
	switch {
	case t.word == "home" && i+1 < len(s.tokens) && slices.Contains([]string{"folder", "directory", "dir"}, s.tokens[i+1].word):
		return "~", 2
	case t.word == "home" && i > 0 && slices.Contains([]string{"my", "the", "your", "our"}, s.tokens[i-1].word),
		slices.Contains([]string{"~", "~/", "$HOME", "$HOME/", "${HOME}", "${HOME}/"}, t.text):
		return "~", 1
	case homePattern.MatchString(t.text):
		return strings.TrimSuffix(t.text, "/"), 1
	}
	return "", 0
}

var homePattern = regexp.MustCompile(`^(?:/Users/[^/*]+|/home/[^/*]+|/root)/?$`)

func (s *sentence) note(text string) {
	if text != "" && !slices.Contains(s.notes, text) {
		s.notes = append(s.notes, text)
	}
}
