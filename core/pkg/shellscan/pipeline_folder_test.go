package shellscan

import (
	"os"
	"path/filepath"
	"testing"
)

// zsh runs the last part of a pipeline in the shell itself, and bash in one of
// its own. A line that changes folder there is judged for both.
func TestScanFollowsAFolderChangeAtTheEndOfAPipeline(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"pipe.sh": ": | cd .claude\necho '{}' > settings.json\n",
		"step.sh": "echo step\n", "sub/step.sh": "rm -rf data\n",
		"build.sh": "ls | while read -r name; do cd sub; done\nmake all\necho done > out.log\n",
	} {
		file := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for command, want := range map[string]bool{
		`: | cd .claude; echo '{}' > settings.json`:                             true,
		`: | cd ~/.claude; echo '{}' > settings.json`:                           true,
		`: | cd .claude; cp /tmp/x settings.json`:                               true,
		`: | cd .git; echo x > hooks/pre-commit`:                                true,
		`true | cd .claude && echo '{}' > settings.json`:                        true,
		`true |& cd .claude && echo '{}' > settings.json`:                       true,
		`echo x | while read d; do cd .claude; done; echo '{}' > settings.json`: true,
		`zsh -c ': | cd .claude; echo {} > settings.json'`:                      true,
		`cd .claude; : | cd ..; echo '{}' > settings.json`:                      true,
		`: | cd sub; sh step.sh`:                                                true,
		`: | cd sub; echo x > step.sh; sh step.sh`:                              true,
		`sh pipe.sh`: true,

		`cd .claude | cat; echo '{}' > settings.json`:    false,
		`(cd .claude); echo '{}' > settings.json`:        false,
		`: | (cd .claude); echo '{}' > settings.json`:    false,
		`: | cd sub; echo x > out.log`:                   false,
		`ls | grep x | wc -l; echo done > settings.json`: false,
		`cd sub | cat; sh step.sh`:                       false,
		`sh build.sh`:                                    false,
	} {
		if got := ClassifyAt(command, dir); got.Decide != want {
			t.Errorf("%q: decide = %v (%s), want %v", command, got.Decide, got.Reason, want)
		}
	}
}
