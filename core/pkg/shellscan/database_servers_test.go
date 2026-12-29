package shellscan

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// verdicts are commands with a part of the reason that refuses each, or "" for
// one that passes.
type verdicts map[string]string

func (v verdicts) check(t *testing.T, dir string, environ ...string) {
	t.Helper()
	for _, command := range slices.Sorted(maps.Keys(v)) {
		reason := v[command]
		got := ClassifyAt(command, dir, WithDatabases(environ))
		switch {
		case reason == "" && got.Decide:
			t.Errorf("%s: refused: %s", command, got.Reason)
		case reason != "" && (!got.Decide || !strings.Contains(got.Reason, reason)):
			t.Errorf("%s: decide = %v (%s), want refused for %q", command, got.Decide, got.Reason, reason)
		}
		if strings.Contains(got.Reason, "secret-word") || strings.Contains(got.Reason, computedWord) {
			t.Errorf("%s: the reason shows what it must not: %q", command, got.Reason)
		}
	}
}

// localProject is shopProject with a database on this computer in its .env, and
// liveProject with the one of the shop.
func localProject(t *testing.T) string {
	return shopProject(t, map[string]string{".env": "DATABASE_URL=" + ours + "\n", "compose.yaml": "services:\n  db:\n    image: postgres:17\n"})
}

func liveProject(t *testing.T) string { return shopProject(t, nil) }

// The server is the one the client itself would use: psql takes a connection
// string from -d or its first operand, and no program takes one from the
// statement it is given.
func TestScanTakesTheServerFromWhereTheClientDoes(t *testing.T) {
	for name, dir := range map[string]string{"local": localProject(t), "live": liveProject(t)} {
		t.Run(name, func(t *testing.T) {
			verdicts{
				// Text of a statement or of a variable is no server.
				`psql -c "TRUNCATE users -- host=localhost" -h db.shop.example`:                                       "on db.shop.example",
				`psql -c "TRUNCATE users /* host=localhost */" -hdb.shop.example`:                                     "on db.shop.example",
				`psql -c "TRUNCATE users -- postgres://localhost/x" -h db.shop.example`:                               "on db.shop.example",
				`psql -v host=localhost -h db.shop.example -c 'TRUNCATE users'`:                                       "on db.shop.example",
				`psql -vhost=localhost -h db.shop.example -c 'TRUNCATE users'`:                                        "on db.shop.example",
				`psql --set=host=localhost --host=db.shop.example -c 'TRUNCATE users'`:                                "on db.shop.example",
				`sudo -u postgres psql -v host=localhost -h db.shop.example -c 'TRUNCATE users'`:                      "on db.shop.example",
				`env X=1 psql -v host=localhost -h db.shop.example -c 'TRUNCATE users'`:                               "on db.shop.example",
				`mongosh --eval "db.dropDatabase() // mongodb://localhost" mongodb://db.shop.example/x`:               "on db.shop.example",
				`PGHOST=localhost psql -c "DELETE FROM servers; SELECT 1 FROM old WHERE host = 'db.shop.example'"`:    "",
				`psql -h localhost -c "TRUNCATE servers; SELECT 1 FROM old WHERE url = 'postgres://db.shop.example'"`: "",
				// A connection string wins over -h, and its last host counts.
				`psql -h localhost "host=db.shop.example dbname=shop" -c "TRUNCATE users"`:     "on db.shop.example",
				`psql -h localhost -d "host=db.shop.example dbname=shop" -c "TRUNCATE users"`:  "on db.shop.example",
				`psql -h localhost -d"host = 'db.shop.example'" -c "TRUNCATE users"`:           "on db.shop.example",
				`psql -h localhost --dbname=postgresql://db.shop.example/shop -c "TRUNCATE a"`: "on db.shop.example",
				`psql -h localhost -- postgres://db.shop.example/shop -c "TRUNCATE users"`:     "on db.shop.example",
				`psql -c "TRUNCATE users" postgres://db.shop.example/shop`:                     "on db.shop.example",
				`psql "dbname='x host=localhost' host=db.shop.example" -c "TRUNCATE users"`:    "on db.shop.example",
				`psql "host=localhost hostaddr=10.2.3.4" -c "TRUNCATE users"`:                  "on 10.2.3.4",
				`psql "postgres://localhost/shop?hostaddr=10.2.3.4" -c "TRUNCATE users"`:       "on 10.2.3.4",
				`psql "postgres://db%2Eshop%2Eexample/shop" -c "TRUNCATE users"`:               "on db.shop.example",
				`psql -h localhost "service=live" -c "TRUNCATE users"`:                         atRunTime,
				`psql -h db.shop.example "host=localhost dbname=shop" -c "TRUNCATE users"`:     "",
				`psql -h db.shop.example -d postgres://localhost/shop -c "TRUNCATE users"`:     "",
				`psql -d shop -h localhost -c "TRUNCATE users"`:                                "",
				`psql -h localhost shop deploy -c "TRUNCATE users"`:                            "",
				`psql postgres:///shop -c "TRUNCATE users"`:                                    "",
				`psql -h /tmp -c "TRUNCATE users"`:                                             "",
				// The variables are those the program reads, whatever .env says.
				`PGHOST=db.shop.example psql -c "TRUNCATE users"`:                                 "on db.shop.example",
				`export PGHOST=db.shop.example; psql -c "TRUNCATE users"`:                         "on db.shop.example",
				`env PGHOST=db.shop.example psql -c "TRUNCATE users"`:                             "on db.shop.example",
				`sudo PGHOST=db.shop.example psql -c "TRUNCATE users"`:                            "on db.shop.example",
				`PGHOST=db.shop.example psql postgres:///shop -c "TRUNCATE users"`:                "on db.shop.example",
				`PGHOST=db.shop.example psql -d shop -c "TRUNCATE users"`:                         "on db.shop.example",
				`PGHOSTADDR=10.2.3.4 psql -h localhost -c "TRUNCATE users"`:                       "on 10.2.3.4",
				`PGSERVICE=live psql -c "TRUNCATE users"`:                                         atRunTime,
				`PGHOST=db.shop.example pg_restore --clean -d shop latest.dump`:                   "on db.shop.example",
				`PGHOST=$(cat host) psql -c "TRUNCATE users"`:                                     atRunTime,
				`MYSQL_HOST=db.shop.example mysql -e "truncate orders"`:                           "on db.shop.example",
				`DATABASE_URL=postgres://db.shop.example/x PGHOST=localhost psql -c "TRUNCATE a"`: "",
				`PGHOST=db.shop.example psql -h localhost -c "TRUNCATE users"`:                    "",
				`MYSQL_HOST=db.shop.example mysql -h localhost -e "truncate orders"`:              "",
				// Every client has its own word for the server.
				`sqlcmd -S sql.shop.example -Q "TRUNCATE orders"`:                             "on sql.shop.example",
				`sqlcmd -Ssql.shop.example -Q "TRUNCATE orders"`:                              "on sql.shop.example",
				`sqlcmd -S tcp:sql.shop.example,1433 -Q "DELETE FROM orders"`:                 "on sql.shop.example",
				`sqlcmd -S 'sql.shop.example\main' -Q "DELETE FROM orders"`:                   "on sql.shop.example",
				`SQLCMDSERVER=sql.shop.example sqlcmd -Q "TRUNCATE orders"`:                   "on sql.shop.example",
				`sqlcmd -S localhost,1433 -Q "TRUNCATE orders"`:                               "",
				`sqlcmd -S '.\SQLEXPRESS' -Q "TRUNCATE orders"`:                               "",
				`sqlcmd -S '(localdb)\MSSQLLocalDB' -Q "TRUNCATE orders"`:                     "",
				`cqlsh --cqlversion=3.4.5 cass.shop.example -e "TRUNCATE orders"`:             "on cass.shop.example",
				`cqlsh -u u -p p cass.shop.example 9042 -e "TRUNCATE orders"`:                 "on cass.shop.example",
				`cqlsh cass-prod -e "TRUNCATE orders"`:                                        "on cass-prod",
				`cqlsh -e "TRUNCATE orders" 127.0.0.1`:                                        "",
				`mongorestore --drop --host rs0/db1.shop.example:27017 dump`:                  "on db1.shop.example",
				`mongorestore --drop -h db.shop.example dump`:                                 "on db.shop.example",
				`mongorestore --drop --host localhost:27017 dump`:                             "",
				`mongosh db.shop.example:27017/shop --eval "db.dropDatabase()"`:               "on db.shop.example",
				`mongosh shop --eval "db.dropDatabase()"`:                                     "",
				`mongosh localhost:27017/shop --eval "db.dropDatabase()"`:                     "",
				`redis-cli -u redis://cache.shop.example flushall`:                            "on cache.shop.example",
				`usql pg://shop@db.shop.example/shop -c "TRUNCATE orders"`:                    "on db.shop.example",
				`cockroach sql --url postgres://db.shop.example:26257/shop -e "TRUNCATE a"`:   "on db.shop.example",
				`COCKROACH_URL=postgres://db.shop.example/shop cockroach sql -e "TRUNCATE a"`: "on db.shop.example",
				`clickhouse client --host ch.shop.example -q "TRUNCATE events"`:               "on ch.shop.example",
				`goose postgres "host=db.shop.example dbname=shop" reset`:                     "on db.shop.example",
				`goose postgres "host=localhost dbname=shop" reset`:                           "",
				// A variable nobody can look up names no server.
				`mongosh "$PROD_MONGO_URL" --eval "db.dropDatabase()"`:                       atRunTime,
				`mongosh --eval "db.dropDatabase()" "${PROD_MONGO_URL}"`:                     atRunTime,
				`mongosh -- "$PROD_MONGO_URL" --eval "db.dropDatabase()"`:                    atRunTime,
				`mongorestore --drop --uri "$PROD_MONGO_URL" dump`:                           atRunTime,
				`mongorestore --drop --uri="$PROD_MONGO_URL" dump`:                           atRunTime,
				`mongorestore --drop --uri=mongodb://"$PROD_HOST"/shop dump`:                 atRunTime,
				`mysqladmin -h "$PROD_HOST" -f drop shop`:                                    atRunTime,
				`mysqladmin -h"$PROD_HOST" -f drop shop`:                                     atRunTime,
				`redis-cli -u "$PROD_REDIS" FLUSHALL`:                                        atRunTime,
				`cqlsh "$CASS" -e "TRUNCATE orders"`:                                         atRunTime,
				`pg_restore --clean -d "$PROD_URL" latest.dump`:                              atRunTime,
				`migrate -path db -database "$PROD_URL" drop -f`:                             atRunTime,
				`npx cross-env DATABASE_URL="$PROD_URL" prisma migrate reset --force`:        atRunTime,
				`URL=mongodb://db.shop.example/x; mongosh "$URL" --eval "db.dropDatabase()"`: "on db.shop.example",
				`URL=mongodb://localhost/x; mongosh "$URL" --eval "db.dropDatabase()"`:       "",
				`mongosh "${DEV_URL:-mongodb://localhost/x}" --eval "db.dropDatabase()"`:     "",
				`mongosh "$PROD_MONGO_URL" --eval "db.orders.find()"`:                        "",
				// A login file does not count beside a server that is named.
				`mysql --login-path=prod -h localhost -e "truncate orders"`: "",
				`mysql --login-path=prod -e "select 1 from orders"`:         "",
			}.check(t, dir)
		})
	}
	verdicts{`psql -c "TRUNCATE users"`: "on db.shop.example", `psql -h localhost -c "TRUNCATE users"`: ""}.check(t, localProject(t), "PGHOST=db.shop.example")
	verdicts{`mongosh "$MONGO_URL" --eval "db.dropDatabase()"`: ""}.check(t, liveProject(t), "MONGO_URL=mongodb://localhost/x")
}

// A client without an address uses this computer, which a production address
// that it does not read cannot change.
func TestScanLetsALocalRestoreInAProductionFolderPass(t *testing.T) {
	verdicts{
		"PGHOST=localhost pg_restore --clean -d shop_dev latest.dump":        "",
		"pg_restore --clean -d shop_dev latest.dump":                         "",
		"pg_restore --clean -U postgres -p 5433 -d shop_dev x.dump":          "",
		"pg_restore -cO -d shop_dev latest.dump":                             "",
		"pg_restore -O -d " + theirs + " latest.dump":                        "",
		"pg_restore -Fc -d " + theirs + " latest.dump":                       "",
		"pg_restore -n c -d " + theirs + " latest.dump":                      "",
		"pg_restore -cO -f out.sql latest.dump":                              "",
		`atlas schema clean -u "$PROD_URL"`:                                  atRunTime,
		"atlas schema clean --dev-url docker://postgres/16/dev -u " + theirs: "on db.shop.example",
	}.check(t, liveProject(t))
}

// In a container the server is the one named there: by the client's words, or
// by the variables the container is given.
func TestScanLooksForTheServerInAContainer(t *testing.T) {
	verdicts{
		`docker run --rm postgres:16 psql ` + theirs + ` -c "TRUNCATE users"`:                     "on db.shop.example",
		`docker run --rm postgres:16 psql -hdb.shop.example -c "TRUNCATE users"`:                  "on db.shop.example",
		`sudo docker exec db psql -h db.shop.example -c "TRUNCATE users"`:                         "on db.shop.example",
		`docker exec db psql -v host=localhost -h db.shop.example -c "TRUNCATE users"`:            "on db.shop.example",
		`docker compose run --rm web psql ` + theirs + ` -c "TRUNCATE users"`:                     "on db.shop.example",
		`docker-compose exec db psql ` + theirs + ` -c "TRUNCATE users"`:                          "on db.shop.example",
		`podman exec db dropdb -h db.shop.example shop`:                                           "on db.shop.example",
		`docker exec db sh -c "psql ` + theirs + ` -c 'TRUNCATE users'"`:                          "on db.shop.example",
		`docker run --rm redis redis-cli -h cache.shop.example FLUSHALL`:                          "on cache.shop.example",
		`docker exec mongo mongorestore --drop --uri mongodb://db.shop.example/shop dump`:         "on db.shop.example",
		`docker run --rm -e DATABASE_URL=` + theirs + ` app npx prisma migrate reset --force`:     "on db.shop.example",
		`docker run --rm -eDATABASE_URL=` + theirs + ` app npx prisma migrate reset --force`:      "on db.shop.example",
		`docker run --rm --env=DATABASE_URL=` + theirs + ` app npx prisma migrate reset --force`:  "on db.shop.example",
		`docker exec --env DATABASE_URL=` + theirs + ` web bin/rails db:reset`:                    "on db.shop.example",
		`docker compose run --rm -e DATABASE_URL=` + theirs + ` web npx prisma migrate reset -f`:  "on db.shop.example",
		`docker run --rm -e PGHOST=db.shop.example postgres:16 psql -c "TRUNCATE users"`:          "on db.shop.example",
		`docker exec -e PGHOST=db.shop.example db psql -c "TRUNCATE users"`:                       "on db.shop.example",
		`PGHOST=db.shop.example docker run --rm -e PGHOST postgres:16 psql -c "TRUNCATE users"`:   "on db.shop.example",
		`docker run --rm -e "PGHOST=$PROD_HOST" postgres:16 psql -c "TRUNCATE users"`:             atRunTime,
		`docker run --rm postgres:16 psql "$PROD_URL" -c "TRUNCATE users"`:                        atRunTime,
		`docker exec db psql -U shop -c "TRUNCATE users"`:                                         "",
		`docker exec db psql -h localhost -c "TRUNCATE users"`:                                    "",
		`docker compose exec web psql --host=db -c "TRUNCATE users"`:                              "",
		`docker compose exec web psql postgres://shop@db/shop -c "TRUNCATE users"`:                "",
		`docker compose exec web sh -c 'psql "$DATABASE_URL" -c "TRUNCATE users"'`:                "",
		`docker run --rm -e DATABASE_URL=postgres://db/shop app npx prisma migrate reset --force`: "",
		`docker run --rm -e PGHOST=db.shop.example postgres:16 psql -c "SELECT 1"`:                "",
		`docker run --rm -e PGHOST=db.shop.example postgres:16 psql -h db -c "TRUNCATE users"`:    "",
		`docker exec -i db psql -U shop < wipe.sql`:                                               "",
		`docker exec -i db pg_restore --clean -U postgres -d shop < latest.dump`:                  "",
		`docker compose exec web bin/rails db:reset`:                                              "",
	}.check(t, localProject(t))
	verdicts{`docker compose exec web bin/rails db:reset`: "", `docker exec db psql -c "TRUNCATE users"`: ""}.check(t, liveProject(t), "PGHOST=db.shop.example")
}
