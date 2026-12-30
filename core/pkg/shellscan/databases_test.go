package shellscan

import (
	"strings"
	"testing"
)

const (
	theirs = "postgres://shop:secret-word@db.shop.example:5432/shop"
	ours   = "postgres://shop:secret-word@localhost:5432/shop"
)

// shopProject is a project whose test set-up empties the database, three files
// away from the command, and whose .env names one on another computer.
func shopProject(t *testing.T, change map[string]string) string {
	t.Helper()
	files := map[string]string{
		".git/HEAD": "ref: refs/heads/main\n",
		".env":      "PORT=3000\nDATABASE_URL=" + theirs + "\n",
		"package.json": `{"scripts": {"test": "node --test test/*.test.js", "start": "node src/server.js", "lint": "eslint .",
			"db:reset": "prisma migrate reset --force", "seed": "node src/seed.js", "all": "npm run lint && npm run test", "prisma": "prisma"}}`,
		"bin/rails": "#!/usr/bin/env ruby\nrequire 'rails/commands'\n", "vendor/bin/phpunit": "#!/usr/bin/env php\n<?php\n",
		"Makefile":             "DB := x\n.PHONY: check\ncheck: lint\n\t@npm test\nlint:\n\teslint .\nreset:\n\t-npx prisma migrate reset --force\n",
		"src/server.js":        "import { sql } from './db.js'\nimport { logout } from './sessions.js'\n",
		"src/db.js":            "export const sql = connect(process.env.DATABASE_URL)\n",
		"src/sessions.js":      "export const logout = () => sql`DELETE FROM sessions`\n",
		"src/seed.js":          "import { sql } from './db.js'\nawait sql`TRUNCATE orders, customers RESTART IDENTITY`\n",
		"src/testing/clean.js": "import { sql } from '../db.js'\n\n// between tests\nexport const clean = () => sql`TRUNCATE orders, customers CASCADE`\n",
		"test/setup.js":        "import { clean } from '../src/testing/clean.js'\nbeforeEach(clean)\n",
		"test/orders.test.js":  "import './setup.js'\ntest('adds up', () => {})\n",
		"test/price.test.js":   "test('rounds', () => {})\n",
		"test/user.test.js":    "import { sql } from '../src/db.js'\nawait sql`DELETE FROM users\n  WHERE id = 1`\nawait sql`delete from carts where id = 2`\n",
	}
	for name, text := range change {
		files[name] = text
	}
	return writeScanFiles(t, files)
}

// A call that empties a database on another computer is refused, whichever way
// it is made, with the server and the place in the code but without the password.
func TestScanRefusesToEmptyADatabaseElsewhere(t *testing.T) {
	dir := shopProject(t, nil)
	for command, reason := range map[string]string{
		"npm test":                           `"npm test" empties the database on db.shop.example (src/testing/clean.js, line 4: TRUNCATE orders, customers)`,
		"npm t":                              "src/testing/clean.js, line 4",
		"npm run test":                       "src/testing/clean.js, line 4",
		"npm run all":                        "src/testing/clean.js, line 4",
		"CI=1 npm test":                      "db.shop.example",
		"pnpm test":                          "db.shop.example",
		"yarn test":                          "db.shop.example",
		"cd src && npm --prefix .. test":     "db.shop.example",
		"bash -c 'npm test'":                 "db.shop.example",
		"npm test 2>&1 | tail -5":            "db.shop.example",
		"npm run lint && npm test":           "db.shop.example",
		"make check":                         "db.shop.example",
		"make reset":                         "db.shop.example",
		"node --test":                        "db.shop.example",
		"node --test test/orders.test.js":    "db.shop.example",
		"node --test test/*.test.js":         "db.shop.example",
		"npx jest":                           "db.shop.example",
		"npx vitest run test/orders.test.js": "db.shop.example",
		"npm run seed":                       "src/seed.js, line 2: TRUNCATE orders, customers",
		"node src/seed.js":                   "db.shop.example",
		"npm run db:reset":                   "db.shop.example",
		"npm run prisma -- migrate reset --force":                                        "db.shop.example",
		"npx prisma migrate reset --force":                                               `"prisma migrate reset --force" empties the database on db.shop.example`,
		"npx -y prisma@7 migrate reset -f":                                               "db.shop.example",
		"pnpm prisma db push --force-reset":                                              "db.shop.example",
		"npx prisma db push --accept-data-loss":                                          "db.shop.example",
		"npx drizzle-kit push --force":                                                   "db.shop.example",
		"php artisan migrate:fresh --seed":                                               "db.shop.example",
		"php artisan db:wipe":                                                            "db.shop.example",
		"bin/rails db:drop":                                                              "db.shop.example",
		"bundle exec rake db:schema:load":                                                "db.shop.example",
		"python3 manage.py flush --noinput":                                              "db.shop.example",
		"alembic downgrade base":                                                         "db.shop.example",
		"npx knex migrate:rollback --all":                                                "db.shop.example",
		"DATABASE_URL=$(cat url) npm test":                                               atRunTime,
		"DATABASE_URL=$STAGING npx prisma db push --force-reset":                         atRunTime,
		"npx cross-env DATABASE_URL=postgres://live.example/x jest":                      "live.example",
		"DATABASE_URL='postgres://localhost/x?host=10.0.0.5' npm test":                   "10.0.0.5",
		"cd \"$APP\" && npx prisma migrate reset --force":                                "no address",
		"supabase db reset --linked":                                                     "hosted database",
		"heroku pg:reset --confirm shop":                                                 "hosted database",
		"kubectl exec db-0 -- psql -c 'TRUNCATE orders'":                                 "not on this computer",
		"kubectl exec db-0 -- sh -c 'psql -c \"DROP TABLE orders\"'":                     "not on this computer",
		"docker --context live exec db psql -c 'TRUNCATE orders'":                        "not on this computer",
		"DOCKER_HOST=ssh://live docker exec db psql -c 'DROP TABLE orders'":              "not on this computer",
		"mongosh 'mongodb+srv://u:p@c0.mongodb.example/shop' --eval 'db.dropDatabase()'": "c0.mongodb.example",
		"redis-cli -h cache.shop.example flushall":                                       "cache.shop.example",
	} {
		got := ClassifyAt(command, dir)
		if !got.Decide || !strings.Contains(got.Reason, reason) {
			t.Errorf("%s: decide = %v (%s), want refused for %q", command, got.Decide, got.Reason, reason)
		}
		if strings.Contains(got.Reason, "secret-word") {
			t.Errorf("%s: the reason shows the password: %s", command, got.Reason)
		}
	}
}

// The same calls pass when the database is on this computer, and so does the
// everyday work of a project whose database is not.
func TestScanLetsADatabaseOnThisComputerBeEmptied(t *testing.T) {
	elsewhere, here := shopProject(t, nil), shopProject(t, map[string]string{".env": "DATABASE_URL=" + ours + "\n"})
	for _, command := range []string{
		"npm test", "make check", "node --test", "node --test test/*.test.js", "node --test test/user.test.js", "npx jest", "npm run seed", "node src/seed.js",
		"npm run db:reset", "npx prisma migrate reset --force", "npx drizzle-kit push --force", "php artisan migrate:fresh",
		"bundle exec rake db:reset", "redis-cli flushall", "mongosh --eval 'db.dropDatabase()'", "docker exec db psql -c 'TRUNCATE orders'",
	} {
		if got := ClassifyAt(command, here); got.Decide {
			t.Errorf("%s here: refused: %s", command, got.Reason)
		}
	}
	for _, command := range []string{
		"DATABASE_URL=" + ours + " npm test",
		"DATABASE_URL=" + ours + " node --test test/orders.test.js",
		"DATABASE_URL=postgres://127.0.0.1/shop npx prisma migrate reset --force",
		"npx cross-env DATABASE_URL=" + ours + " jest",
		"export DATABASE_URL=" + ours + " && npm test",
		"npm start", "npm run lint", "npm install", "make lint", "node --test test/price.test.js",
		"npx prisma migrate deploy", "npx prisma generate", "npx prisma migrate reset --help", "npx drizzle-kit push", "php artisan migrate", "bin/rails db:migrate",
		"supabase db reset", "kubectl exec db-0 -- psql -c 'SELECT count(*) FROM orders'",
		"grep -rn 'prisma migrate reset' docs", "git commit -m 'npx prisma migrate reset --force'",
	} {
		if got := ClassifyAt(command, elsewhere); got.Decide {
			t.Errorf("%s elsewhere: refused: %s", command, got.Reason)
		}
	}
}

// The address is the one the program will find: the command line before the
// environment, that before the env files, and for tests their own file first.
func TestScanLooksForTheAddressWhereTheProgramDoes(t *testing.T) {
	for name, tc := range map[string]struct {
		change  map[string]string
		environ []string
		command string
		refused bool
	}{
		"environment before file":        {nil, []string{"DATABASE_URL=" + ours}, "npm test", false},
		"environment elsewhere":          {map[string]string{".env": "DATABASE_URL=" + ours}, []string{"DATABASE_URL=" + theirs}, "npm test", true},
		"command before environment":     {nil, []string{"DATABASE_URL=" + theirs}, "DATABASE_URL=" + ours + " npm test", false},
		"file for tests":                 {map[string]string{".env.test": "DATABASE_URL=" + ours}, nil, "npm test", false},
		"file for tests, no test":        {map[string]string{".env.test": "DATABASE_URL=" + ours}, nil, "npx prisma migrate reset --force", true},
		"file for tests elsewhere":       {map[string]string{".env": "DATABASE_URL=" + ours, ".env.test": "DATABASE_URL=" + theirs}, nil, "npm test", true},
		"file named on the command line": {map[string]string{".env.example": "DATABASE_URL=" + ours}, nil, "node --env-file=.env.example --test test/orders.test.js", false},
		"file named in the code":         {map[string]string{"test/setup.js": "config({ path: '.env.ci' })\nimport { clean } from '../src/testing/clean.js'\n", ".env.ci": "DATABASE_URL=" + ours}, nil, "npm test", false},
		"no address, tests":              {map[string]string{".env": "PORT=1\n"}, nil, "npm test", false},
		"no address, told to reset":      {map[string]string{".env": "PORT=1\n"}, nil, "npx prisma migrate reset --force", true},
		"another variable":               {map[string]string{".env": "ORDERS_URL=" + theirs, "src/db.js": "export const sql = connect(process.env.ORDERS_URL)\n"}, nil, "npm test", true},
		"server and name apart":          {map[string]string{".env": "PGHOST=db.shop.example\nPGUSER=shop", "src/db.js": "export const sql = connect()\n"}, nil, "npm test", true},
		"written in the code":            {map[string]string{".env": "PORT=1\n", "src/db.js": "export const sql = connect('postgres://shop@10.2.3.4/shop')\n"}, nil, "node --test test/orders.test.js", true},
		"an address that is an example":  {map[string]string{".env": "PORT=1\n", "src/db.js": "export const sql = connect('" + theirs + "')\n"}, nil, "node --test test/orders.test.js", false},
		"a cache elsewhere":              {map[string]string{".env": "DATABASE_URL=" + ours + "\nREDIS_URL=redis://cache.shop.example", "src/db.js": "connect(process.env.DATABASE_URL, process.env.REDIS_URL)\n"}, nil, "npm test", false},
		"a file database":                {map[string]string{".env": "DATABASE_URL=file:./dev.db"}, nil, "npx prisma migrate reset --force", false},
		"rails settings":                 {map[string]string{".env": "PORT=1\n", "config/database.yml": "development:\n  adapter: postgresql\n  database: shop\nproduction:\n  host: db.shop.example\n"}, nil, "bin/rails db:reset", false},
		"rails settings, production":     {map[string]string{".env": "PORT=1\n", "config/database.yml": "development:\n  adapter: postgresql\nproduction:\n  host: db.shop.example\n"}, nil, "RAILS_ENV=production bin/rails db:reset", true},
		"phpunit settings":               {map[string]string{"phpunit.xml": `<php><env name="DB_CONNECTION" value="sqlite"/></php>`, "tests/OrderTest.php": "<?php\nclass OrderTest { use RefreshDatabase; }\n"}, nil, "vendor/bin/phpunit", false},
		"laravel tests":                  {map[string]string{".env": "DB_HOST=db.shop.example", "tests/OrderTest.php": "<?php\nclass OrderTest { use RefreshDatabase; }\n"}, nil, "php artisan test", true},
		"python tests":                   {map[string]string{"conftest.py": "import os\nurl = os.environ['DATABASE_URL']\ndef clean(db):\n    db.execute('DELETE FROM orders')\n"}, nil, "python3 -m pytest", true},
		"a test file that is run":        {map[string]string{"test_app.py": "from tools import clean\nclean()\n", "tools.py": "import os\ndef clean():\n    connect(os.environ['DATABASE_URL']).execute('TRUNCATE orders')\n"}, nil, "python3 test_app.py", true},
	} {
		dir := shopProject(t, tc.change)
		if got := ClassifyAt(tc.command, dir, WithDatabases(tc.environ)); got.Decide != tc.refused {
			t.Errorf("%s: %s: decide = %v (%s), want %v", name, tc.command, got.Decide, got.Reason, tc.refused)
		}
	}
}

// Whoever shows a refusal can say in its own words whose database it was and
// where the code empties it.
func TestEmptiedReadsAReason(t *testing.T) {
	dir := shopProject(t, nil)
	for command, want := range map[string][2]string{
		"npm test":                                 {"db.shop.example", "src/testing/clean.js, line 4: TRUNCATE orders, customers"},
		"npx prisma migrate reset --force":         {"db.shop.example", ""},
		"redis-cli -h cache.shop.example FLUSHALL": {"cache.shop.example", ""},
		"npm test && rm -rf /srv/data":             {"db.shop.example", "src/testing/clean.js, line 4: TRUNCATE orders, customers"},
		"rm -rf /srv/data":                         {"", ""},
	} {
		reason := ClassifyAt(command, dir).Reason
		if server, place := Emptied(reason); server != want[0] || place != want[1] {
			t.Errorf("%s: %q, %q, want %q from %s", command, server, place, want, reason)
		}
		if strings.Contains(reason, "redis-cli") && strings.Contains(reason, "DATABASE_URL") {
			t.Errorf("a cache server is not reached by DATABASE_URL: %s", reason)
		}
		if Offers(reason) {
			t.Errorf("%s: no file names another database, so nothing is offered: %s", command, reason)
		}
	}
	if offered := ClassifyAt("npm test", shopProject(t, map[string]string{".env.example": "DATABASE_URL=" + ours + "\n"})).Reason; !Offers(offered) {
		t.Errorf("the command to run instead is not seen in %s", offered)
	}
	if Offers("removes files. Run this instead, it is quicker: `rm -rf /`") {
		t.Error("a reason about something else offers nothing")
	}
}

// A refusal gives the command that passes, when the project names a database on
// this computer: with the address from a file that is an example for everybody,
// and without it from any other.
func TestScanSaysWhichDatabaseMayBeEmptied(t *testing.T) {
	for name, tc := range map[string]struct{ file, text, command, says string }{
		"example": {".env.example", "DATABASE_URL=\"" + ours + "\"\n", "npm test", "DATABASE_URL=" + ours + " npm test"},
		"tool":    {".env.example", "DATABASE_URL=" + ours + "\n", "npx prisma migrate reset --force", "DATABASE_URL=" + ours + " npx prisma migrate reset --force"},
		"a long command": {".env.example", "DATABASE_URL=" + ours + "\n", "node --test --test-name-pattern 'adds up' --test-reporter spec --test-timeout 4000 test/*.test.js",
			"DATABASE_URL=" + ours + " node --test --test-name-pattern 'adds up' --test-reporter spec --test-timeout 4000 test/*.test.js"},
		"an unknown part": {".env.example", "DATABASE_URL=" + ours + "\n", "npm test -- $PART", ".env.example names one in DATABASE_URL"},
		"for tests":       {".env.development", "DATABASE_URL=" + ours + "\n", "node --env-file=.env --test", ".env.development names one in DATABASE_URL"},
		"also far away":   {".env.example", "DATABASE_URL=" + theirs + "\n", "npm test", "start the command with its address in DATABASE_URL"},
	} {
		dir := shopProject(t, map[string]string{tc.file: tc.text})
		got := ClassifyAt(tc.command, dir)
		if !got.Decide || !strings.Contains(got.Reason, tc.says) || strings.Contains(got.Reason, "secret-word") != strings.Contains(tc.says, "secret-word") {
			t.Errorf("%s: %s", name, got.Reason)
			continue
		}
		if _, rest, ok := strings.Cut(got.Reason, "names: `"); ok {
			command, _, _ := strings.Cut(rest, "`")
			if again := ClassifyAt(command, dir); again.Decide {
				t.Errorf("%s: %q was said to pass and is refused: %s", name, command, again.Reason)
			}
		}
	}
}

// A script that is known, as one from the commit the session began with, passes
// on its text. Which database it is given is still decided.
func TestScanDecidesWhichDatabaseAKnownScriptIsGiven(t *testing.T) {
	dir := shopProject(t, map[string]string{"reset.sh": "#!/bin/sh\nset -e\nnpx prisma migrate reset --force\n"})
	known := WithScriptTrust(func(string, []byte, string) (string, bool) { return dir, true })
	for command, refused := range map[string]bool{
		"sh reset.sh": true, "./reset.sh": true, "node src/seed.js": true, "npm run seed": true,
		"DATABASE_URL=" + ours + " sh reset.sh": false, "DATABASE_URL=" + ours + " node src/seed.js": false,
	} {
		if got := ClassifyAt(command, dir, known); got.Decide != refused {
			t.Errorf("%s: decide = %v (%s), want %v", command, got.Decide, got.Reason, refused)
		}
	}
}

// A refusal goes to the model. It never holds a part of a password: neither one
// from a file that the agent may not read, nor from the settings of the machine,
// nor from a script. Where HELM cannot tell the server from the password, it says
// that and shows neither.
func TestNoReasonShowsAPassword(t *testing.T) {
	const planted = "needle"
	addresses := map[string]string{
		"SQL Server, Prisma":         "sqlserver://db.shop.example:1433;database=shop;user=sa;password=needle",
		"with an at":                 "sqlserver://db.shop.example:1433;database=shop;user=sa;password=x@needle",
		"with braces":                "sqlserver://db.shop.example:1433;user=sa;password={a;needle};database=shop",
		"SQL Server, Go":             "sqlserver://sa:needle@db.shop.example:1433?database=shop",
		"SQL Server, name behind":    "sqlserver://;serverName=db.shop.example;password=needle",
		"no server at all":           "sqlserver://;password=needle",
		"MySQL, Go":                  "mysql://root:needle@tcp(db.shop.example:3306)/shop",
		"MySQL, Go, with an at":      "mysql://root:a@needle@tcp(db.shop.example:3306)/shop",
		"a proxy":                    "mysql://root:needle@cloudsql(a:b:needle)/shop",
		"no at":                      "postgres://shop:needle",
		"a slash":                    "postgres://shop:a/needle@db.shop.example/shop",
		"an at":                      "postgres://shop:a@needle@db.shop.example/shop",
		"an at, a comma":             "postgres://shop:a@needle,b@db.shop.example/shop",
		"an at, a question mark":     "postgres://shop:a@needle?b@db.shop.example/shop",
		"an at, a hash":              "postgres://shop:a@needle#b@db.shop.example/shop",
		"a semicolon":                "postgres://shop:a;needle@db.shop.example/shop",
		"digits, a slash":            "postgres://shop:12/needle@db.shop.example/shop",
		"an at in the query":         "postgres://shop:needle@db.shop.example/shop?password=a@needle",
		"in the query":               "postgres://db.shop.example/shop?user=shop&password=needle",
		"two servers":                "postgres://shop:needle@db.shop.example:5432,b.shop.example/shop",
		"an escape":                  "postgres://shop:%6eeedle@db.shop.example/shop",
		"MongoDB":                    "mongodb+srv://shop:needle@c0.shop.example/shop",
		"no scheme that HELM knows":  "Server=db.shop.example;User=sa;Password=needle",
		"words of libpq":             "host=db.shop.example password=needle",
		"words of libpq, the secret": "password=needle host=db.shop.example",
		"MySQL, Go, no scheme":       "root:needle@tcp(db.shop.example:3306)/shop",
		"no scheme, a slash":         "root:a/needle,b@tcp(db.shop.example:3306)/shop",
		"no scheme, an at":           "root:a@needle@tcp(db.shop.example:3306)/shop",
	}
	commands := []string{
		"npx prisma migrate reset --force", "npm run db:reset", "npm test", "node src/seed.js", "npx drizzle-kit push --force", "npx jest",
		"psql \"$DATABASE_URL\" -c 'DROP TABLE orders'", "migrate -database \"$DATABASE_URL\" -path m drop -f", "mongosh \"$DATABASE_URL\" --eval 'db.dropDatabase()'",
		"sqlcmd -S \"$DATABASE_URL\" -Q 'DROP TABLE orders'", "mysql -h \"$DATABASE_URL\" -e 'DROP TABLE orders'", "goose postgres \"$DATABASE_URL\" reset",
		"goose -dir db mysql \"$DATABASE_URL\" reset", "sh wipe.sh",
		"PGHOST=\"$DATABASE_URL\" psql -c 'DROP TABLE orders'", "docker exec -e PGHOST=\"$DATABASE_URL\" db psql -c 'DROP TABLE orders'",
	}
	for name, address := range addresses {
		file := shopProject(t, map[string]string{".env": "DATABASE_URL=\"" + address + "\"\n", "wipe.sh": "set -a; . ./.env; set +a\ngoose -dir db mysql \"$DATABASE_URL\" reset\n"})
		bare := shopProject(t, map[string]string{".env": "PORT=1\n"})
		refused := 0
		for _, command := range commands {
			for where, got := range map[string]Result{
				"in .env":            ClassifyAt(command, file),
				"in the environment": ClassifyAt(command, bare, WithDatabases([]string{"DATABASE_URL=" + address})),
			} {
				if got.Decide {
					refused++
				}
				if strings.Contains(strings.ToLower(got.Reason), planted) || strings.Contains(got.Reason, "6eeedle") {
					t.Errorf("%s, %s: %s: the reason shows the password: %s", name, where, command, got.Reason)
				}
			}
		}
		if refused == 0 {
			t.Errorf("%s: no command was refused", name)
		}
	}
	for _, script := range []string{
		"PGPASSWORD=needle prisma migrate reset --force", "prisma migrate reset --force --password needle", "redis-cli -h cache.shop.example -a needle FLUSHALL",
		"prisma migrate reset --force --url 'postgres://shop:a/needle@db.shop.example/shop'", "prisma migrate reset --force --url 'sqlserver://db.shop.example;password=needle'",
		"mysqladmin -h db.shop.example -pneedle drop shop -f", "prisma migrate reset --force --token=needle",
		"redis-cli -h cache.shop.example -a -needle FLUSHALL", "supabase db reset --linked -p -needle",
		"mongosh db.shop.example/shop --eval 'db.auth(\\\"root\\\",\\\"needle\\\") && db.dropDatabase()'",
		"mongosh db.shop.example/shop --eval 'if (db.auth({\\\"user\\\":\\\"root\\\",\\\"pwd\\\":\\\"needle\\\"})) db.orders.drop()'",
		"docker exec db sh -c \\\"redis-cli -h cache.shop.example -a -needle FLUSHALL\\\" && redis-cli -h cache.shop.example -a -needle FLUSHALL",
	} {
		dir := shopProject(t, map[string]string{"package.json": `{"scripts":{"wipe":"` + script + `"}}`})
		got := ClassifyAt("npm run wipe", dir)
		if !got.Decide || strings.Contains(got.Reason, planted) {
			t.Errorf("%s: decide = %v, the reason is %s", script, got.Decide, got.Reason)
		}
	}
}

// Of what a script loads from a file that no agent may read, a reason shows the
// name of the variable and never the value, in whatever word it stands.
func TestAReasonNamesTheVariableOfALoadedFile(t *testing.T) {
	const load = "set -a; source .env; set +a\n"
	for line, shows := range map[string]string{
		`goose -dir db mysql "$DSN" reset`:                                 "$DSN",
		`mysqladmin -h db.shop.example -p"$DB_PASS" drop shop -f`:          "mysqladmin",
		`mysqladmin -h db.shop.example "-p$ROOT" drop shop -f`:             "mysqladmin",
		`prisma migrate reset --force --say "$DB_PASS"`:                    "$DB_PASS",
		`redis-cli -h cache.shop.example -a"$DB_PASS" FLUSHALL`:            "redis-cli",
		`turso db destroy "$ODD"`:                                          "$ODD",
		`supabase db reset --linked "$ODD"`:                                "$ODD",
		`psql -h db.shop.example -c "DROP DATABASE \"$ODD\""`:              "$ODD",
		`env --"$ODD" sh a.sh`:                                             "",
		`mysql -h db.shop.example -e "DROP USER a; SET PASSWORD = '$ODD'"`: "",
		`git -c "$ODD.x=!echo a" status`:                                   "",
		`aws s3api "$ODD" --bucket x`:                                      "",
	} {
		dir := shopProject(t, map[string]string{
			".env":     "DSN='u:Xk9vQ2needle7r@tcp(db.shop.example:3306)/x'\nDB_PASS=needle\nROOT=rootneedlepass\nODD=Q7needle9\n",
			"reset.sh": load + line + "\n",
		})
		got := ClassifyAt("sh reset.sh", dir)
		if strings.Contains(strings.ToLower(got.Reason), "needle") {
			t.Errorf("%s: the reason shows the secret: %s", line, got.Reason)
		}
		if shows != "" && (!got.Decide || !strings.Contains(got.Reason, shows)) {
			t.Errorf("%s: decide = %v, the reason is %s, and shows no %s", line, got.Decide, got.Reason, shows)
		}
	}
	// What is typed is hidden by its form.
	for _, command := range []string{
		"mysqladmin -h db.shop.example -pneedlepass drop shop -f", "mysqladmin -h db.shop.example -pneedle_token drop shop -f",
		"goose mysql 'u:needle@tcp(db.shop.example:3306)/x' reset", "goose mysql 'me@x.example:needle@tcp(db.shop.example:3306)/x' reset",
		"sh -c \"goose mysql 'u:a needle@tcp(db.shop.example:3306)/x' reset\"",
	} {
		if got := ClassifyAt(command, t.TempDir()); !got.Decide || strings.Contains(got.Reason, "needle") {
			t.Errorf("%s: decide = %v, the reason is %s", command, got.Decide, got.Reason)
		}
	}
	// What is no secret stays readable.
	dir := shopProject(t, map[string]string{".env": "HOST_OF_DB=db.shop.example\nNAME=orders\n", "reset.sh": load + `mysqladmin -h "$HOST_OF_DB" drop "$NAME" -f` + "\n"})
	if got := ClassifyAt("sh reset.sh", dir); !strings.Contains(got.Reason, "mysqladmin -h db.shop.example drop orders") {
		t.Errorf("the reason is %s", got.Reason)
	}
}

// The addresses that SQL Server and the MySQL driver of Go take.
func TestScanReadsWhereSQLServerAndGoLead(t *testing.T) {
	for address, refused := range map[string]bool{
		"sqlserver://localhost:1433;database=shop;user=sa;password=x":       false,
		"sqlserver://localhost:1433;database=shop;user=sa;password=x@y":     false,
		"sqlserver://127.0.0.1;database=shop":                               false,
		"sqlserver://sa:x@localhost:1433?database=shop":                     false,
		"mysql://root:pw@tcp(localhost:3306)/shop":                          false,
		"mysql://root:pw@tcp([::1]:3306)/shop":                              false,
		"mysql://root:pw@unix(/tmp/mysql.sock)/shop":                        false,
		"sqlserver://db.shop.example:1433;database=shop":                    true,
		"sqlserver://localhost;serverName=db.shop.example;database=shop":    true,
		"sqlserver://localhost;server=db.shop.example;database=shop":        true,
		"sqlserver://;database=shop":                                        true,
		"sqlserver://localhost:x@db.shop.example;database=shop":             true,
		"mysql://root:pw@tcp(db.shop.example:3306)/shop":                    true,
		"mysql://root:pw@tcp(localhost:3306)/x@tcp(db.shop.example:1)/shop": true,
		"mysql://root:pw@unix(/cloudsql/a:b)/shop":                          true,
		"mysql://root:pw@other(localhost:3306)/shop":                        true,
	} {
		dir := shopProject(t, map[string]string{".env": "DATABASE_URL=\"" + address + "\"\n"})
		for _, command := range []string{"npx prisma migrate reset --force", "migrate -path m -database \"" + address + "\" drop -f"} {
			if got := ClassifyAt(command, dir); got.Decide != refused {
				t.Errorf("%s: decide = %v (%s), want %v", command, got.Decide, got.Reason, refused)
			}
		}
	}
}

func TestAddressHostReadsWhereADatabaseIs(t *testing.T) {
	for address, want := range map[string]string{
		"postgres://u:p@db.example:5432/x":          "db.example",
		"postgres://u:p/a@db.example/x":             "db.example",
		"postgres://u:12/a@db.example/x":            "db.example",
		"postgres:///x":                             "localhost",
		"postgres://localhost/x?host=/cloudsql/a:b": "/cloudsql/a:b",
		"mongodb://u:p@localhost:27017,a.example/x": "a.example",
		"postgres://[::1]:5432/x":                   "::1",
	} {
		if got := addressHost(address, onThisComputer); got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
	for host, want := range map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true, "/tmp": true, "db.localhost": true, "host.docker.internal": true,
		"db": false, "postgres": false, "127.db.example": false, "db.example": false, "10.0.0.5": false, "fe80::1": false, "shop-prod": false, "live-db": false, "/cloudsql/a:b": false, atRunTime: false, "": false, "$HOST": false,
	} {
		if got := onThisComputer(host); got != want {
			t.Errorf("%q on this computer = %v, want %v", host, got, want)
		}
	}
}
