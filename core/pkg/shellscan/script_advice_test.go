package shellscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A refused script is told what passes instead, and that does pass.
func TestRefusedScriptIsToldWhatPassesInstead(t *testing.T) {
	for _, tc := range []struct{ name, refused, says, instead string }{
		{"own.sh", "D=/tmp/work; rm -rf \"$D\"; mkdir -p \"$D\"\ntouch \"$D/x\"\n", "mktemp -d",
			"D=$(mktemp -d)\ntrap 'rm -rf \"$D\"' EXIT\ntouch \"$D/x\"\n"},
		{"own.py", "import shutil, os\nD = '/tmp/work'\nshutil.rmtree(D, ignore_errors=True)\nos.makedirs(D)\n", "tempfile.mkdtemp",
			"import shutil, tempfile\nD = tempfile.mkdtemp()\nopen(D + '/x', 'w').write('x')\nshutil.rmtree(D)\n"},
		{"text.py", "exec(open('helper.py').read().split('# cut')[0])\nprint(name)\n", "import the file",
			"from helper import name\nprint(name)\n"},
		{"computed.sh", "bash $WHERE/step.sh\n", "write out the paths", "bash ./step.sh\n"},
	} {
		dir := t.TempDir()
		write := func(name, content string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("helper.py", "name = 'x'\n# cut\n")
		write("step.sh", "echo step\n")
		command := map[string]string{".sh": "bash ", ".py": "python3 "}[filepath.Ext(tc.name)] + tc.name
		write(tc.name, tc.refused)
		if result := ClassifyAt(command, dir); !result.Decide || !strings.Contains(result.Reason, tc.says) {
			t.Errorf("%s: refused %v, %q; want a refusal that says %q", tc.name, result.Decide, result.Reason, tc.says)
		}
		write(tc.name, tc.instead)
		if result := ClassifyAt(command, dir); result.Decide {
			t.Errorf("%s: what the refusal proposes is refused: %s", tc.name, result.Reason)
		}
	}
}

func TestPythonWithoutItsSiteModuleIsRead(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"plain.py": "print('x')\n", "delete.py": "import shutil\nshutil.rmtree('x')\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for command, refused := range map[string]bool{
		"python3 -S plain.py": false, "python3 -I -S plain.py": false, "python3 -S delete.py": true, "python3 -S -c 'print(1)'": true, "python3 -IS plain.py": true,
	} {
		if result := ClassifyAt(command, dir); result.Decide != refused {
			t.Errorf("%q: refused %v (%s), want %v", command, result.Decide, result.Reason, refused)
		}
	}
}
