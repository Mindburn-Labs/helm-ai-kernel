package shellscan

import "testing"

// Where the file system finds a program whatever the case of its name, a capital
// letter does not take a command out of the rules.
func TestAProgramIsJudgedWhateverItsCase(t *testing.T) {
	before := foldsNames
	t.Cleanup(func() { foldsNames = before })
	dir := writeScanFiles(t, map[string]string{"bad.sh": "rm -rf /srv/data\n", "Deploy.sh": "echo a\n", "own.sh": "Git() { echo a; }\nGit push --force\n"})
	for _, folds := range []bool{true, false} {
		foldsNames = folds
		for command, want := range map[string]bool{
			"Git push --force": folds, "GIT push --force origin main": folds, "Terraform destroy": folds, "Find . -delete": folds, "RM -rf /srv/data": true,
			"Dropdb -h db.shop.example shop": folds, "SH bad.sh": folds, "sudo Git push --force": folds, "Timeout 5 Git push --force": folds,
			"echo x | Xargs Rm -rf": folds, "sh -c 'Git push --force'": folds,
			"git push --force": true,
			// A shell carries these out only as they are written, and a function is
			// found only by its own name.
			"Exit 0; git push --force": true,
			"Git status":               false,
			"./Deploy.sh":              false,
			"sh own.sh":                false,
		} {
			if got := ClassifyAt(command, dir); got.Decide != want {
				t.Errorf("folds %v: %s: decide = %v, want %v (%s)", folds, command, got.Decide, want, got.Reason)
			}
		}
	}
}
