package shellscan

import "testing"

const composed = `services:
  db:
    image: postgres:17
  cache:
    container_name: shop-cache
    networks:
      back:
        aliases: [sessions]
  orders-live:
    image: postgres:17
volumes:
  customers: {}
`

// A host is this computer only when something proves it. A bare name proves
// nothing: a computer looks it up in the domain of its network.
func TestScanTakesOnlyAProvenHostForThisComputer(t *testing.T) {
	const drop = ` -c "DROP TABLE users"`
	common := verdicts{
		`dropdb -h customers shop`:                                                "dropdb",
		`dropdb --host customers shop`:                                            "dropdb",
		`PGHOST=customers dropdb shop`:                                            "dropdb",
		`psql -h proddb` + drop:                                                   "proddb",
		`psql -h pg-main -c "TRUNCATE invoices"`:                                  "pg-main",
		`mysql -h warehouse -e "TRUNCATE TABLE stock"`:                            "warehouse",
		`redis-cli -h sessions-eu FLUSHALL`:                                       "sessions-eu",
		`mongosh mongodb://ledger/shop --eval "db.dropDatabase()"`:                "ledger",
		`DATABASE_URL=postgres://billing/shop npx prisma migrate reset -f`:        "billing",
		`psql -h 127.db.shop.example` + drop:                                      "127.db.shop.example",
		`psql -h 127.0.0.1.nip.example` + drop:                                    "nip.example",
		`psql -h 127.1.1.900` + drop:                                              "127.1.1.900",
		`psql -h ::ffff:10.1.2.3` + drop:                                          "10.1.2.3",
		`psql -h localhost,customers` + drop:                                      "customers",
		`psql -h xlocalhost` + drop:                                               "xlocalhost",
		`psql 'postgres://localhost?@db.shop.example/x'` + drop:                   "db.shop.example",
		`psql 'postgres://localhost#@db.shop.example/x'` + drop:                   "db.shop.example",
		`psql 'postgres://localhost?x=1@db.shop.example/x'` + drop:                "db.shop.example",
		`psql 'postgres://db.shop.example?@localhost/x'` + drop:                   unreadServer,
		`psql 'postgres://a@db.shop.example,b@localhost/x'` + drop:                unreadServer,
		`psql 'postgres://localhost/x?host=::1&host=db.shop.example'` + drop:      "db.shop.example",
		`psql 'postgres://localhost/x?hostaddr=10.1.2.3'` + drop:                  "10.1.2.3",
		`psql 'postgres://db.shop.example/x?host=localhost'` + drop:               "db.shop.example",
		`psql 'postgres://localhost/x?service=main'` + drop:                       atRunTime,
		`PGSERVICE=main psql -h localhost` + drop:                                 atRunTime,
		`psql "service=main host=localhost"` + drop:                               atRunTime,
		`psql 'postgres://db.shop.example:54x/x'` + drop:                          unreadServer,
		`DATABASE_URL='postgres://localhost?@db.shop.example/x' npm run db:reset`: "db.shop.example",

		`psql -h localhost` + drop:                                "",
		`psql -h LocalHost` + drop:                                "",
		`psql -h 127.0.0.1` + drop:                                "",
		`psql -h 127.8.9.10` + drop:                               "",
		`psql -h ::1` + drop:                                      "",
		`psql -h /tmp` + drop:                                     "",
		`psql 'postgres://[::1]:5433/x'` + drop:                   "",
		`psql 'postgres://me:pw@localhost:5433/x'` + drop:         "",
		`psql 'postgres://me@localhost/x?sslmode=disable'` + drop: "",
		`psql 'postgres://me@localhost/x?host=/tmp'` + drop:       "",
		`psql postgres:///x -h localhost` + drop:                  "",
	}
	t.Run("no compose file", func(t *testing.T) {
		common.check(t, liveProject(t))
		verdicts{
			`psql -h db -c "TRUNCATE users"`:                             `"db"`,
			`docker run --rm postgres:17 psql -h db -c "TRUNCATE users"`: "db",
		}.checkAny(t, liveProject(t))
	})
	t.Run("laravel", func(t *testing.T) {
		verdicts{
			`DB_HOST=127.0.0.1:3306 php artisan migrate:fresh`:    "",
			`DB_HOST=localhost php artisan migrate:fresh`:         "",
			`DB_HOST=billing php artisan migrate:fresh`:           "billing (a name without a dot",
			`DB_HOST=localhost,billing php artisan migrate:fresh`: "billing",
		}.check(t, shopProject(t, map[string]string{".env": "PORT=3000\n"}))
	})
	t.Run("compose file", func(t *testing.T) {
		dir := shopProject(t, map[string]string{"compose.yaml": composed, "web/index.js": ""})
		common.check(t, dir)
		for _, dir := range []string{dir, dir + "/web"} {
			verdicts{
				`dropdb -h db shop`:                                                     "",
				`psql -h DB -c "TRUNCATE users"`:                                        "",
				`redis-cli -h cache FLUSHALL`:                                           "",
				`redis-cli -h shop-cache FLUSHALL`:                                      "",
				`redis-cli -h sessions FLUSHALL`:                                        "",
				`docker compose exec web psql -h db -c "TRUNCATE users"`:                "",
				`DATABASE_URL=postgres://db:5432/shop npx prisma migrate reset --force`: "",
				`docker compose exec web psql -h customers -c "TRUNCATE users"`:         "customers",
				`psql -h orders-live -c "TRUNCATE users"`:                               "orders-live",
				`psql -h back -c "TRUNCATE users"`:                                      "back",
			}.check(t, dir)
		}
	})
	t.Run("broken compose file", func(t *testing.T) {
		verdicts{`dropdb -h db shop`: "dropdb"}.check(t, shopProject(t, map[string]string{"docker-compose.yml": "services: [db\n db:"}))
	})
}

// checkAny is check, where a refused line needs no certain reason.
func (v verdicts) checkAny(t *testing.T, dir string) {
	t.Helper()
	for command := range v {
		if got := ClassifyAt(command, dir); !got.Decide {
			t.Errorf("%s: let through", command)
		}
	}
}
