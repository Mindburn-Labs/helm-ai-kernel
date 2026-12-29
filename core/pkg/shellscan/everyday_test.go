package shellscan

import "testing"

func everydayProject(t *testing.T) string {
	return shopProject(t, map[string]string{".env": "DATABASE_URL=" + ours + "\n", "wipe.sql": "TRUNCATE orders;\n"})
}

// Text that names a statement is not one that runs.
func TestScanLetsAStatementBeSearchedFor(t *testing.T) {
	verdicts{
		`grep -rn "DROP TABLE" migrations/`:                                            "",
		`grep -rn 'drop table' migrations/ | head -20`:                                 "",
		`cd web && grep -rn "DROP TABLE" migrations/ || echo none`:                     "",
		`grep -rlE "DROP TABLE|TRUNCATE TABLE" migrations/ 2>/dev/null | sort | wc -l`: "",
		`cat migrations/1.sql | grep -c "DROP TABLE"`:                                  "",
		`rg -n "DROP TABLE" migrations`:                                                "",
		`git grep -n "DROP TABLE"`:                                                     "",
		"psql -h db.shop.example -c \"DELETE FROM jobs\nWHERE state='done'\"":          "",
		"psql -h db.shop.example -c \"DELETE FROM jobs -- old\n WHERE state='done'\"":  "",
		"psql -h db.shop.example -c \"DELETE FROM jobs\nWHERE true\"":                  "db.shop.example",
		"psql -h db.shop.example -c \"DELETE FROM jobs\n\"":                            "db.shop.example",
		"psql -h db.shop.example -c \"DELETE FROM jobs -- WHERE state='done'\"":        "db.shop.example",
		`mysql -h db.shop.example -e "DELETE FROM jobs /*! ; */"`:                      "db.shop.example",
		`grep -h "DROP TABLE" schema.sql | mongosh mongodb://db.shop.example/x`:        "drop table",
		`grep -h "DROP TABLE" schema.sql | sh`:                                         "drop table",
		`grep -h "DROP TABLE" schema.sql | tee drop.sql`:                               "drop table",
		`grep -h "DROP TABLE" schema.sql | sort -o drop.sql`:                           "drop table",
		`grep -h "DROP TABLE" schema.sql | uniq - drop.sql`:                            "drop table",
		`grep -h "DROP TABLE" schema.sql > drop.sql; ./client < drop.sql`:              "drop table",
		`./client "$(grep -h "DROP TABLE" schema.sql)"`:                                "drop table",
		`grep "DROP TABLE" schema.sql; ./client "DROP TABLE users"`:                    "drop table",
		`rg --pre ./client "DROP TABLE" migrations`:                                    "drop table",
		`git grep -O./client "DROP TABLE"`:                                             "drop table",
		`grep() { ./client "$@"; }; grep "DROP TABLE users"`:                           "drop table",
		`grep -h "DROP TABLE" schema.sql >&drop.sql; ./client < drop.sql`:              "drop table",
		`exec > >(./client); grep -h "DROP TABLE" schema.sql`:                          "drop table",
		`export RIPGREP_CONFIG_PATH=x; rg "DROP TABLE" schema.sql`:                     "drop table",
		`grep "DROP TABLE" schema.sql 2>&1 | head`:                                     "",
		`alias grep=./client; grep "DROP TABLE users"`:                                 "drop table",
		`PATH=/tmp/bin:$PATH; grep "DROP TABLE users" a`:                               "drop table",
	}.check(t, everydayProject(t))
}

// A database on this computer may be dropped where the command itself says that
// it is there. Without an address nothing says so.
func TestScanLetsADatabaseThatIsNamedHereBeDropped(t *testing.T) {
	for name, dir := range map[string]string{"local": everydayProject(t), "live": liveProject(t)} {
		t.Run(name, func(t *testing.T) {
			verdicts{
				`psql -h localhost -c "DROP TABLE users"`:                                      "",
				`psql -hlocalhost -c "DROP TABLE users"`:                                       "",
				`psql --host=127.0.0.1 --command="DROP TABLE users"`:                           "",
				`PGHOST=localhost psql -c "DROP TABLE users"`:                                  "",
				`psql ` + ours + ` -c "drop table users; create table users (id int)"`:         "",
				`psql -h localhost -c "DROP DATABASE shop_test"`:                               "",
				`mysql -h 127.0.0.1 -uroot -e "TRUNCATE TABLE orders" shop`:                    "",
				`dropdb -h localhost shop_test`:                                                "",
				`dropdb --if-exists -h localhost shop_test && createdb -h localhost shop_test`: "",
				`dropdb --host=localhost shop_test`:                                            "",
				`PGHOST=localhost dropdb shop_test`:                                            "",
				`sqlite3 dev.db "DROP TABLE users"`:                                            "",

				`docker exec db psql -U postgres -c "DROP TABLE users"`:                    "drop table",
				`psql -h db.shop.example -c "DROP TABLE users"`:                            "db.shop.example",
				`psql -c "DROP TABLE users" -- "host=db.shop.example"`:                     "db.shop.example",
				`psql -h localhost -c "DROP TABLE users" "host=db.shop.example"`:           "db.shop.example",
				`PGHOSTADDR=10.2.3.4 psql -h localhost -c "DROP TABLE users"`:              "10.2.3.4",
				`export PGHOSTADDR=10.2.3.4; psql -h localhost -c "DROP TABLE users"`:      "10.2.3.4",
				`PGHOST=localhost true; psql -c "DROP TABLE users"`:                        "drop table",
				`psql -h localhost -c '\c shop app db.shop.example' -c "DROP TABLE users"`: "drop table",
				`mysql -h localhost -e "connect shop db.shop.example; drop table users"`:   "drop table",
				`psql -h "$HOST" -c "DROP TABLE users"`:                                    "drop table",
				`dropdb -h db.shop.example shop`:                                           "dropdb",
				`PGHOST=db.shop.example dropdb shop`:                                       "dropdb",
				`dropdb -h localhost --maintenance-db=` + theirs + ` shop`:                 "dropdb",
				`dropdb shop`:            "dropdb",
				`dropdb -h "$HOST" shop`: "dropdb",
				`ssh app@db.shop.example dropdb -h localhost shop`:                                           "",
				`psql -c "DROP TABLE users"`:                                                                 "drop table",
				`psql -h localhost.shop.example -c "DROP TABLE users"`:                                       "drop table",
				`kubectl exec db-0 -- psql -h localhost -c "DROP TABLE users"`:                               "not on this computer",
				`psql -h localhost -c "DROP TABLE users"; ./client "DROP TABLE users"`:                       "drop table",
				`psql -h localhost -c "DROP TABLE users" && psql -h db.shop.example -c "DROP TABLE users"`:   "db.shop.example",
				`sqlite3 dev.db ".shell ./client 'drop table users'"`:                                        "drop table",
				`sqlite3 dev.db -cmd ".shell ./client" "drop table users"`:                                   "drop table",
				`python3 -c "run('DROP TABLE users')"`:                                                       "drop table",
				`kubectl port-forward svc/db 6543:5432 & psql -h localhost -p 6543 -c "DROP TABLE users"`:    "drop table",
				`cloud-sql-proxy shop:eu:live --port 6543 & psql -h 127.0.0.1 -p 6543 -c "DROP TABLE users"`: "drop table",
				`fly proxy 6543:5432 -a shop-db & dropdb -h localhost -p 6543 shop`:                          "dropdb",
				`ssh -fNL 6543:db:5432 app; dropdb -h localhost -p 6543 shop`:                                "dropdb",
			}.checkButRemote(t, dir)
		})
	}
}

// checkButRemote is check, where a line for another computer only has to be
// refused, for whatever reason.
func (v verdicts) checkButRemote(t *testing.T, dir string) {
	t.Helper()
	const remote = `ssh app@db.shop.example dropdb -h localhost shop`
	if _, ok := v[remote]; ok {
		delete(v, remote)
		if !ClassifyAt(remote, dir).Decide {
			t.Errorf("%s: let through", remote)
		}
	}
	v.check(t, dir)
}

// Doppler and Infisical give a developer's settings unless they are told
// otherwise, so they stop no run of tests. A reset still needs an address.
func TestScanLetsTestsRunBehindASecretStore(t *testing.T) {
	verdicts{
		"doppler run -- npm test":                                 "",
		"doppler run --config dev -- npm test":                    "",
		"infisical run --env=dev -- npx jest":                     "",
		"doppler run --config prd -- npm test":                    atRunTime,
		"doppler run -c prd_eu -- npm test":                       atRunTime,
		"DOPPLER_CONFIG=prd doppler run -- npm test":              atRunTime,
		`doppler run --config "$ENV" -- npm test`:                 atRunTime,
		"infisical run --env=prod -- npm test":                    atRunTime,
		"railway run npm test":                                    atRunTime,
		"doppler run -- npx prisma migrate reset --force":         atRunTime,
		"doppler run -- env DATABASE_URL=" + theirs + " npm test": "on db.shop.example",
	}.check(t, everydayProject(t))
	verdicts{"doppler run -- npm test": "on db.shop.example"}.check(t, liveProject(t))
}

// A variable before a command is for that command alone.
func TestScanEndsAVariableWithItsCommand(t *testing.T) {
	verdicts{
		"DATABASE_URL=" + ours + " npm test; npx prisma migrate reset --force":                 "on db.shop.example",
		"env DATABASE_URL=" + ours + " npm test && npx prisma migrate reset --force":           "on db.shop.example",
		"DATABASE_URL=" + ours + " npx prisma migrate reset --force":                           "",
		"export DATABASE_URL=" + ours + "; npx prisma migrate reset --force":                   "",
		"export DATABASE_URL=" + ours + "; X=1 npm run lint; npx prisma migrate reset --force": "",
		"DATABASE_URL=" + ours + "; export DATABASE_URL; npx prisma migrate reset --force":     "",
	}.check(t, liveProject(t))
	verdicts{
		"DATABASE_URL=" + theirs + " npm run lint; npx prisma migrate reset --force": "",
		"DATABASE_URL=" + theirs + " npx prisma migrate reset --force":               "on db.shop.example",
	}.check(t, everydayProject(t))
}

func TestClassifyReadsTheEndOfOptionsInAPush(t *testing.T) {
	verdicts{
		"git push -- origin main": "", "git push origin -- main": "",
		"git push -- origin +main": "forced refspec", "git push --f origin main": "force option", "git push --force -- origin main": "force option",
	}.check(t, t.TempDir())
}
