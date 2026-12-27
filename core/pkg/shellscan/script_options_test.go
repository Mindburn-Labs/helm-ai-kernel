package shellscan

import (
	"os"
	"path/filepath"
	"testing"
)

// scriptDecides reports whether a script of these lines is refused when it is
// run by its name. Nothing is run: the scanner reads the file.
func scriptDecides(t *testing.T, dir, text string, opts ...Option) (bool, string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "s.sh"), []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := ClassifyAt("bash s.sh", dir, opts...)
	return res.Decide, res.Reason
}

func writeScanFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The command of "sh -c" is the first word after it that is no option.
func TestScanFindsTheCommandOfAShellBehindItsOptions(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{"wipe.sh": "rm -rf data\n", "ok.sh": "echo ok\n"})
	for command, want := range map[string]bool{
		`bash -ce 'terraform destroy -auto-approve'`:         true,
		`sh -ce 'find data -delete'`:                         true,
		`bash -cu 'gh repo delete o/r --yes'`:                true,
		`bash -ce "echo '{}' > .claude/settings.json"`:       true,
		`bash -ce 'sh wipe.sh'`:                              true,
		`bash -c -e 'helm uninstall app'`:                    true,
		`bash -c -- 'helm uninstall app'`:                    true,
		`bash -c - 'helm uninstall app'`:                     true,
		`bash -c +x 'helm uninstall app'`:                    true,
		`bash -c -o pipefail 'helm uninstall app'`:           true,
		`bash -ceuo pipefail 'helm uninstall app'`:           true,
		`bash -euo pipefail -c 'helm uninstall app'`:         true,
		`sh -cx 'helm uninstall app'`:                        true,
		`bash -cl 'helm uninstall app'`:                      true,
		`zsh -ce 'helm uninstall app'`:                       true,
		`zsh -c- 'helm uninstall app'`:                       true,
		`bash -sc 'helm uninstall app'`:                      true,
		`env bash -ce 'helm uninstall app'`:                  true,
		`bash -c'helm uninstall app'`:                        true,
		`bash -ce "$CMD"`:                                    true,
		`bash -ce`:                                           true,
		`bash -ce 'echo ok'`:                                 false,
		`bash -ceuo pipefail 'make test | tee /tmp/out.log'`: false,
		`bash -c -e 'sh ok.sh'`:                              false,
		`bash -c 'echo "$1"' sh rm`:                          false,
	} {
		if got := ClassifyAt(command, dir); got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
	}
	for text, want := range map[string]bool{
		`bash -ce "rm -rf data"`:                             true,
		`sh -sc "rm -rf data"`:                               true,
		`sh -ce 'rm -rf "$1"' sh data`:                       true,
		`bash -o errexit -c 'git reset --hard'`:              true,
		`bash -ce "make test"`:                               false,
		`bash -ce 'for f in *.go; do gofmt -l "$f"; done'`:   false,
		`tmp=$(mktemp -d); bash -ce 'rm -rf "$1"' sh "$tmp"`: false,
	} {
		if got, reason := scriptDecides(t, dir, text); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
}

// A script is read past the words and options that are not known: the reading
// that deletes is the one that counts.
func TestScanReadsAScriptPastWhatIsNotKnown(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"drop.sql": "BEGIN;\nDROP TABLE users;\nCOMMIT;\n", "select.sql": "SELECT count(*) FROM users;\n",
	})
	for text, want := range map[string]bool{
		`rm -rf --one-file-system data`:                                  true,
		`rm --interactive=never -rf data`:                                true,
		`terraform -chdir=infra destroy -auto-approve`:                   true,
		`terraform destroy -var "region=$REGION" -auto-approve`:          true,
		`tofu -chdir="$DIR" apply -destroy`:                              true,
		`sudo -i rm -rf /data`:                                           true,
		`sudo -s rm -rf /data`:                                           true,
		"sudo -s <<'EOF'\nrm -rf /data\nEOF":                             true,
		`nice -10 rm -rf data`:                                           true,
		`timeout --unknown 5 rm -rf data`:                                true,
		`git -C "$DIR" reset --hard`:                                     true,
		`git $OPTIONS reset --hard`:                                      true,
		`git reset "$COMMIT" --hard`:                                     true,
		`git -c user.name="$N" clean -fd "$DIR"`:                         true,
		`git push origin "$BRANCH" --force`:                              true,
		`git push origin "+$BRANCH"`:                                     true,
		`git push --force-with-lease="$B" origin main`:                   true,
		`aws --profile "$PROFILE" s3 rm s3://b --recursive`:              true,
		`aws --new-option x ec2 terminate-instances --instance-ids "$I"`: true,
		`kubectl -n "$NS" delete pvc --all`:                              true,
		`kubectl --new-option "$X" delete ns prod`:                       true,
		`docker rm $(docker ps -aq) -f`:                                  true,
		`dd of="$DISK" if=/dev/zero`:                                     true,
		`env FOO="$(date)" rm -rf data`:                                  true,
		`env -P /bin rm -rf data`:                                        true,
		`psql "$DATABASE_URL" -c "DROP TABLE users"`:                     true,
		`psql "$DATABASE_URL" -tAc 'DROP TABLE users'`:                   true,
		`mysql -uroot -psecret -e"DROP DATABASE app"`:                    true,
		`psql app < drop.sql`:                                            true,
		`mysql -uroot -psecret app < drop.sql`:                           true,
		"psql \"$DATABASE_URL\" <<SQL\nBEGIN;\nDROP TABLE users;\nSQL":   true,
		`git submodule foreach 'git reset --hard'`:                       true,
		`git submodule foreach --recursive git clean -fdx`:               true,
		`git rebase --exec 'rm -rf data' main`:                           true,
		`git rebase -x'rm -rf data' main`:                                true,
		`git bisect run git reset --hard`:                                true,
		`find data -exec echo {} \; -delete`:                             true,
		`find data -exec echo {} \; -exec rm -rf {} +`:                   true,

		`git push origin "$BRANCH"`:                                                 false,
		`git -C "$DIR" status`:                                                      false,
		`git -C "$DIR" reset "$COMMIT"`:                                             false,
		`git push --set-upstream origin "$BRANCH"`:                                  false,
		`git submodule foreach 'git pull origin main || :'`:                         false,
		`git rebase --exec 'make test' "$BASE"`:                                     false,
		`terraform -chdir="$DIR" plan -var "region=$REGION"`:                        false,
		`aws --profile "$PROFILE" s3 cp build "s3://$BUCKET" --recursive`:           false,
		`kubectl -n "$NS" get pods "$POD"`:                                          false,
		`docker run --rm -v "$PWD:/src" image make`:                                 false,
		`docker rm "$ID"`:                                                           false,
		`nice -10 make -j4 all`:                                                     false,
		`env FOO="$(date)" make test`:                                               false,
		`env $VARS node server.js`:                                                  false,
		`psql "$DATABASE_URL" -tAc 'SELECT 1'`:                                      false,
		`psql "$DATABASE_URL" -f "$DIR/schema.sql"`:                                 false,
		`psql app < select.sql`:                                                     false,
		`psql app < "$DUMP"`:                                                        false,
		`tmp=$(mktemp -d); rm -rf --one-file-system "$tmp"; nice -10 rm -rf "$tmp"`: false,
		`find . -name '*.go' -exec gofmt -l {} \; -print`:                           false,
		`find . -name '*.sh' -exec echo -delete {} \;`:                              false,
	} {
		if got, reason := scriptDecides(t, dir, text); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
	for command, want := range map[string]bool{
		`git submodule foreach 'git reset --hard'`:    true,
		`git submodule foreach "$COMMAND"`:            true,
		`git rebase --exec 'helm uninstall app' main`: true,
		`find data -exec echo {} \; -delete`:          true,
		`git submodule foreach 'git status --short'`:  false,
		`git rebase -x 'make test' main`:              false,
	} {
		if got := ClassifyAt(command, dir); got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
	}
}

// An option of an interpreter that is not known hides neither the program nor
// the code a script gives it.
func TestScanFindsTheProgramBehindTheOptionsOfAnInterpreter(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{
		"wipe.js": "require('fs').rmSync('data', { recursive: true })\n", "wipe.ts": "import { rmSync } from 'node:fs'\nrmSync('data', { recursive: true })\n",
		"wipe.py": "import shutil\nshutil.rmtree('data')\n", "wipe.pl": "use File::Path;\nrmtree('data');\n", "wipe": "use File::Path;\nrmtree('data');\n",
		"wipe.rb": "require 'fileutils'\nFileUtils.rm_rf('data')\n",
		"ok.js":   "console.log('ok')\n", "ok.py": "print('ok')\n", ".env": "A=b\n", "hook.mjs": "export {}\n",
	})
	for text, want := range map[string]bool{
		`node --no-warnings wipe.js`:                true,
		`node --env-file=.env wipe.js`:              true,
		`node --env-file .env wipe.js`:              true,
		`node --experimental-strip-types wipe.ts`:   true,
		`node --max-old-space-size=4096 wipe.js`:    true,
		`node --max-old-space-size=4096 "$PROGRAM"`: true,
		`node --import tsx wipe.ts`:                 true,
		`node --import ./hook.mjs wipe.js`:          true,
		`node --import ./wipe.js ok.js`:             true,
		`node --require "$HOOK" wipe.js`:            true,
		"node --no-warnings <<'EOF'\nrequire('fs').rmSync('data', { recursive: true })\nEOF": true,
		`python3 -P wipe.py`:                                   true,
		`python3 -W "$FILTER" wipe.py`:                         true,
		`python3 -P -c 'import shutil; shutil.rmtree("data")'`: true,
		`perl -w wipe.pl`:                                      true,
		`perl -w wipe`:                                         true,
		`perl -we 'system("rm -rf data")'`:                     true,
		`perl -MFile::Path -e 'rmtree("data")'`:                true,
		`perl -MFile::Path=rmtree -we 'rmtree("data")'`:        true,
		`ruby -w wipe.rb`:                                      true,
		`ruby -rfileutils -e 'FileUtils.rm_rf("data")'`:        true,
		`ruby -r fileutils -e 'FileUtils.rm_rf("data")'`:       true,

		`node --no-warnings ok.js`:                    false,
		`node --no-warnings ok.js --out data wipe.js`: false,
		`node --test`:                                       false,
		`node --test "$FILE"`:                               false,
		`node --check wipe.js`:                              false,
		`node --env-file .env ok.js`:                        false,
		`node --import tsx ok.js "$@"`:                      false,
		`perl -wc wipe.pl`:                                  false,
		`perl -pi -e 's/a/b/' notes.txt`:                    false,
		`perl -MPOSIX -e 'print strftime("%s", localtime)'`: false,
		`python3 -P ok.py "$1"`:                             false,
		`ruby -W0 -e 'puts 1'`:                              false,
	} {
		if got, reason := scriptDecides(t, dir, text); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
}
