package shellscan

import (
	"strings"
	"testing"
)

// A database on another computer is also emptied by a program beside the usual
// client, through the command line of its host, and by a command that runs
// there or with the addresses of a secret store.
func TestScanRefusesTheOtherWaysToEmptyADatabase(t *testing.T) {
	here := shopProject(t, map[string]string{".env": "DATABASE_URL=" + ours + "\n",
		"wipe.sql": "-- start again\nDROP TABLE IF EXISTS orders;\nCREATE TABLE orders (id int);\n"})
	for command, reason := range map[string]string{
		`psql -h db.shop.example -c "delete from only orders"`:                                         "db.shop.example",
		`psql -h db.shop.example -c "DELETE FROM orders o"`:                                            "db.shop.example",
		`psql -h db.shop.example -c "DELETE FROM orders WHERE true"`:                                   "db.shop.example",
		`psql -h db.shop.example -c "delete from orders where 1 = 1 returning id"`:                     "db.shop.example",
		`psql -h db.shop.example -c "DELETE FROM orders RETURNING id"`:                                 "db.shop.example",
		`psql -h db.shop.example -c "/* x */ truncate/**/orders"`:                                      "db.shop.example",
		`psql -h db.shop.example -c "DROP OWNED BY shop"`:                                              "db.shop.example",
		`psql -hdb.shop.example -c "TRUNCATE orders"`:                                                  "db.shop.example",
		`psql "host=db.shop.example dbname=shop" -c "TRUNCATE orders"`:                                 "db.shop.example",
		`psql service=live -c "TRUNCATE orders"`:                                                       atRunTime,
		`mysql -hdb.shop.example shop -e"truncate orders"`:                                             "db.shop.example",
		`mysql -h db.shop.example --execute="truncate orders" shop`:                                    "db.shop.example",
		`mysqladmin -h db.shop.example -f drop shop`:                                                   "db.shop.example",
		`pg_restore --clean -h db.shop.example -d shop dump`:                                           "db.shop.example",
		`pg_restore -c -d postgres://db.shop.example/shop dump`:                                        "db.shop.example",
		`mongorestore --drop --uri mongodb://db.shop.example/shop dump`:                                "db.shop.example",
		`cqlsh db.shop.example -e "TRUNCATE orders"`:                                                   "db.shop.example",
		`atlas schema clean -u postgres://u:p@db.shop.example/shop`:                                    "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop flask db downgrade base`:                         "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop npx mikro-orm schema:drop`:                       "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop npx payload migrate:fresh`:                       "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop dotnet ef database drop -f`:                      "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop rails runner "User.delete_all"`:                  "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop php artisan tinker --execute "User::truncate()"`: "db.shop.example",
		`DATABASE_URL=postgres://db.shop.example/shop npx prisma db execute --file wipe.sql`:           "db.shop.example",
		`npx wrangler d1 execute shop --remote --command "DELETE FROM orders"`:                         "hosted database",
		`npx wrangler d1 execute shop --remote --file wipe.sql`:                                        "hosted database",
		`turso db shell shop "delete from orders"`:                                                     "hosted database",
		`heroku pg:psql -a shop -c "TRUNCATE orders"`:                                                  "hosted database",
		`supabase db query --linked "TRUNCATE orders"`:                                                 "hosted database",
		`bq query "DELETE FROM shop.orders WHERE true"`:                                                "hosted database",
		`aws rds-data execute-statement --resource-arn x --sql "TRUNCATE orders"`:                      "hosted database",
		`firebase firestore:delete --all-collections --force`:                                          "hosted database",
		`firebase database:remove /`:                                                                   "hosted database",
		`heroku run rails db:reset -a shop`:                                                            "not on this computer",
		`heroku run -a shop -- rake db:drop`:                                                           "not on this computer",
		`fly ssh console -a shop -C "bin/rails db:drop"`:                                               "not on this computer",
		`kubectl exec app-0 -- npx prisma migrate reset --force`:                                       "not on this computer",
		`kubectl exec app-0 -- sh -c "cd /app && rails db:drop"`:                                       "not on this computer",
		`railway run npx prisma migrate reset --force`:                                                 atRunTime,
		`railway run -s web npm run db:reset`:                                                          atRunTime,
		`doppler run -- npx prisma migrate reset --force`:                                              atRunTime,
		`doppler run --config live -- npm run db:reset`:                                                atRunTime,
		`infisical run --env=prod -- psql -c "TRUNCATE orders"`:                                        atRunTime,
		`op run --env-file=live.env -- npx prisma migrate reset --force`:                               atRunTime,
		`DATABASE_URL=postgres://localhost/shop doppler run -- npx prisma migrate reset --force`:       atRunTime,
	} {
		got := ClassifyAt(command, here)
		if !got.Decide || !strings.Contains(got.Reason, reason) {
			t.Errorf("%s: decide = %v (%s), want refused for %q", command, got.Decide, got.Reason, reason)
		}
		if Offers(got.Reason) && strings.Contains(command, " run ") {
			t.Errorf("%s: the refusal offers a command whose address the store sets again: %s", command, got.Reason)
		}
	}
}

// The ordinary use of the same programs passes.
func TestScanLetsTheOtherProgramsDoTheirOrdinaryWork(t *testing.T) {
	dir := shopProject(t, map[string]string{"add.sql": "CREATE TABLE notes (id int);\nDELETE FROM orders WHERE id = 1;\n",
		"app.py": "from db import db\n\ndef reset():\n    db.drop_all()\n"})
	for _, command := range []string{
		`psql -h db.shop.example -c "DELETE FROM orders WHERE id = 1"`,
		`psql -h db.shop.example -c "DELETE FROM orders USING old WHERE orders.id = old.id"`,
		`psql -h db.shop.example -c "DELETE FROM orders WHERE truely = 1"`,
		`psql -h db.shop.example -c "SELECT count(*) FROM orders"`,
		`mysql -hdb.shop.example -e "DELETE FROM orders LIMIT 10" shop`,
		`mysql -e "TRUNCATE orders" shop`,
		`psql "host=localhost dbname=shop" -c "TRUNCATE orders"`,
		"mysqladmin -h db.shop.example status", "mysqladmin drop shop",
		"pg_restore -h db.shop.example -d shop dump", "pg_restore --clean -f out.sql dump", "pg_restore --clean -h localhost -d shop dump",
		"mongorestore --uri mongodb://db.shop.example/shop dump", "mongorestore --drop dump",
		`cqlsh -e "TRUNCATE orders"`, `cqlsh db.shop.example -e "SELECT * FROM orders"`,
		"atlas schema inspect -u postgres://db.shop.example/shop", "atlas schema clean -u postgres://localhost/shop",
		"flask db downgrade", "flask db upgrade", "flask --app app.py run", "npx payload migrate", "dotnet ef database update", "dotnet build",
		`rails runner "puts User.count"`, `php artisan tinker --execute "User::count()"`,
		"npx prisma db execute --file add.sql",
		`npx wrangler d1 execute shop --local --command "DELETE FROM orders"`, `npx wrangler d1 execute shop --command "DELETE FROM orders"`,
		`npx wrangler d1 execute shop --remote --command "SELECT 1"`, "npx wrangler d1 execute shop --remote --file add.sql", "npx wrangler deploy src/seed.js",
		`turso db shell shop "select 1"`, `heroku pg:psql -a shop -c "SELECT 1"`, `bq query "SELECT 1"`, "aws rds-data execute-statement --sql 'SELECT 1'",
		"heroku run rails db:migrate -a shop", "heroku logs -a shop", "fly deploy", `fly ssh console -C "bin/rails db:migrate"`,
		"kubectl exec app-0 -- rails db:migrate", "kubectl exec app-0 -- npx prisma migrate deploy", "docker compose exec app rails db:reset",
		"railway run npm start", "railway up", "doppler run -- npm start", "doppler run -- npx prisma migrate deploy", "doppler secrets",
		"doppler run -- env DATABASE_URL=" + ours + " npx prisma migrate reset --force",
		"op run -- npm run lint",
	} {
		if got := ClassifyAt(command, dir); got.Decide {
			t.Errorf("%s: refused: %s", command, got.Reason)
		}
	}
}

// A forced push is one also by the commands git push itself runs, as a program
// of its own, for all refs at once, and through GitHub.
func TestClassifyDecidesAForcedPushWhicheverWay(t *testing.T) {
	for _, command := range []string{
		"git push --force origin main", "git push origin +main",
		"git push --mirror origin", "git push --mir origin", "git push --prune origin", "git push --prune origin 'refs/heads/*'",
		"git send-pack --force origin main", "git send-pack origin +main", "git send-pack --mirror ../shop.git", "git -C sub send-pack --force origin main",
		"git http-push --force https://git.example/x.git main", "git http-push https://git.example/x.git +main",
		"git-push --force origin main", "git-send-pack --force origin main", "/usr/lib/git-core/git-send-pack --force ../shop.git main",
		"env A=b git-send-pack --force origin main", "sh -c 'git send-pack --force origin main'", "git status && git send-pack --force origin main",
		"hub push --force origin main", "hub push origin +main",
		"gh repo sync octo/app --force", "gh repo sync --force --branch main",
		"gh api -X PATCH repos/octo/app/git/refs/heads/main -f sha=abc -F force=true",
		"gh api --method PATCH /repos/octo/app/git/refs/heads/main -F force=true -f sha=abc",
		"gh api -X PATCH repos/octo/app/git/refs/heads/main -f sha=abc --field=force=true",
	} {
		got := Classify(command)
		if !got.Decide || !strings.Contains(got.Reason, "forc") && !strings.Contains(got.Reason, "every ref") {
			t.Errorf("%s: decide = %v (%s), want refused as a forced push", command, got.Decide, got.Reason)
		}
	}
	for _, command := range []string{
		"git push", "git push origin main", "git push -u origin feature", "git push --tags", "git push origin v1.2.3",
		"git push --progress origin main", "git push --porcelain origin main", "git push origin --delete old", "git push --follow-tags",
		"git send-pack origin main", "git-push origin main", "hub push origin main", "hub pull", "hub sync",
		"gh repo sync octo/app", "gh repo sync", "gh pr merge 1 --squash", "gh repo view octo/app",
		"gh api repos/octo/app/git/refs/heads/main", "gh api -X PATCH repos/octo/app -F force=true",
		"gh api -X PATCH repos/octo/app/git/refs/heads/main -f sha=abc", "gh api -X PATCH repos/octo/app/git/refs/heads/main -f sha=abc -F force=false",
		"git commit -m 'git send-pack --force origin main'", "git stash push", "git help send-pack", "git fetch --prune", "git remote prune origin",
	} {
		if got := Classify(command); got.Decide {
			t.Errorf("%s: refused: %s", command, got.Reason)
		}
	}
}
