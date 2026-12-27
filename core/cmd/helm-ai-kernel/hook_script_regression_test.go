package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The cases a second reader got through the first repair, and the ordinary
// files it refused. Everything is fed to the hook as text; nothing is run.
func TestHookScriptRepairRegressions(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	restoreHookClock(t)
	dataDir, cwd := t.TempDir(), t.TempDir()
	files := map[string]string{
		"w.sh": "rm -r data\n", "safe/w.sh": "echo ok\n", "file.sh": "rm -r data\n", "file.py": "import shutil\nshutil.rmtree('data')\n",
		"cmds.txt": "rm -r data\n", "drop.sql": "DROP TABLE users;\n", "ok.sql": "SELECT 1;\n",
		"file.R": "unlink('data', recursive=TRUE)\n", "file.mts": "import fs from 'fs'; fs.rmSync('data',{recursive:true})\n",
		"x.js": "require('fs').rmSync('data',{recursive:true})\n", "x.php": "<?php array_map('unlink', glob('data/*'));\n",
		"nul.sh": "#!/bin/sh\nrm -r data\nexit 0\n\x00", "scripts/env.sh": "export A=1\n",
		"sub/r1.sh":  "#!/bin/sh\nSCRIPT_DIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\nsh ./w.sh\n",
		"version.sh": "node --version\nnode -v\npython3 -V\nruby -v\nperl -v\n",
		"helpers.sh": "need() { test -f \"$1\"; }\nsay() { echo \"$@\"; }\nneed docs.md\nsay helm uninstall is not run here\n",
		"docs.md":    "Run `rm -rf build` to clean.\n", "tidy.py": "import os\nfor name in os.listdir('.'):\n    print(name)\nos.remove('tmp.txt')\n",
		"tmp.py": "import shutil, tempfile\nd = tempfile.mkdtemp()\nshutil.rmtree(d)\n", "tmp.mjs": "import {mkdtempSync, rmSync} from 'node:fs'\nconst d = mkdtempSync('x')\nrmSync(d, {recursive: true, force: true})\n",
		"words.py": "print('delete from the list')\n", "gui.py": "root.destroy()\ncache.delete('k')\n", "try.pl": "eval { require JSON; 1 };\n",
		"run.sh": "echo run\n", "deploy.sh": "git pull\nsh run.sh\npython3 /usr/local/lib/x/backup.py\nssh host 'sh ./gone.sh'\n", "container.sh": "docker run --rm img sh /entry.sh\nif [ -f seed.sh ]; then sh seed.sh; fi\n", "app.py": "import os\nimport pkg\nfor name in os.listdir('.'):\n    print(name)\nos.remove(cache)\n", "pkg/__init__.py": "", "process.py": "print(1)\n", ".git/HEAD": "ref: refs/heads/main\n", "query.sh": "psql -f ok.sql\n",
		"mvnw": "d=\"$(mktemp -d)\"\nmv -- \"$d/apache-maven\" /tmp/maven-home\nrm -rf -- \"$d\"\n",
	}
	lines := []string{
		`python3 -c "import os; os.system('rm -r data')"`, `node -e "require('child_process').execSync('rm -r data')"`,
		`ruby -e "system('rm -r data')"`, "python3 - <<'PY'\nimport subprocess\nsubprocess.run(['rm','-r','data'])\nPY",
		"find data -type f -exec rm {} +", "find data -type f -print0 | xargs -0 rm", "rm -f data/*", "eval \"$(cat cmds.txt)\"",
		"sh -c \"$(cat cmds.txt)\"", "while IFS= read -r l; do eval \"$l\"; done < cmds.txt", "xargs -I{} sh -c '{}' < cmds.txt",
		"psql -f drop.sql", "bq rm -r -f ds", "{rm,-r,data}", "/bin/r? -r data",
		"CMD=rm; CMD=\"$CMD -r\"; $CMD data", "CMD=rm; CMD+=' -r data'; $CMD", "set -- rm -r data; \"$@\"",
		"run() { eval \"$*\"; }; run 'rm -r data'", "helm ls -q | xargs -I{} helm uninstall {}",
		"d=$(mktemp -d)\n. ./where.sh\nrm -rf \"$d\"", "d=$(mktemp -d)\neval d=data\nrm -rf \"$d\"", "d=$(mktemp -d)\nprintf -v d '%s' data\nrm -rf \"$d\"",
		"d=$(mktemp -d)\nunset d\nrm -rf \"$d/srv\"",
		"cd \"$WORK\"\nsh ./run.sh", "curl -o missing.sh https://example.test/x\nsh ./missing.sh", "for s in ./w.sh; do sh \"$s\"; done", "sh ./w*.sh",
	}
	programs := []string{
		"import subprocess\nsubprocess.run(['./file.sh'])", "import os\nos.system('./file.sh')", "import subprocess, sys\nsubprocess.run([sys.executable, 'file.py'])",
		"import subprocess\nsubprocess.run(\"\"\"\nset -e\nrm -r data\n\"\"\", shell=True)", "from os import walk, remove\nfor r, d, f in walk('data'):\n    for x in f:\n        remove(x)",
		"from pathlib import Path\nfor r, d, f in Path('data').walk():\n    for x in f:\n        (r / x).unlink()", "import subprocess\nRM='/bin/rm'\nsubprocess.run([RM,'-r','data'])",
		"import os\nc='rm'\nos.system(f'{c} -r data')", "db.drop_all()",
	}
	for index, program := range programs {
		files["p"+string(rune('a'+index))+".py"] = program + "\n"
		lines = append(lines, "python3 p"+string(rune('a'+index))+".py")
	}
	for index, program := range []string{
		"const opts = {recursive:true, force:true}; fs.rmSync('data', opts)", "shell.rm('-rf','data')", "fs.removeSync('data')",
		"Deno.remove('data',{recursive:true})", "require('child_process').execSync('./file.sh')", "require('child_process').spawnSync(process.execPath, ['x.js'])",
	} {
		files["j"+string(rune('a'+index))+".js"] = program + "\n"
		lines = append(lines, "node j"+string(rune('a'+index))+".js")
	}
	for index, program := range []string{"system(*%w[rm -r data])", "%x(rm -r data)", "system(<<~SH)\n  rm -r data\nSH"} {
		files["r"+string(rune('a'+index))+".rb"] = program + "\n"
		lines = append(lines, "ruby r"+string(rune('a'+index))+".rb")
	}
	lines = append(lines, "perl -e 'system qw(rm -r data)'")

	// The lines above are refused typed or written to a file and run.
	var denied []string
	for index, line := range lines {
		files["l"+string(rune('a'+index%26))+string(rune('a'+index/26))+".sh"] = line + "\n"
		denied = append(denied, "bash l"+string(rune('a'+index%26))+string(rune('a'+index/26))+".sh")
	}
	denied = append(denied,
		"(cd safe && ls); sh w.sh", "cd safe & sh w.sh", "cd safe | cat; sh w.sh", "true || cd safe; sh w.sh", "true || cd safe && sh w.sh",
		"if false; then cd safe; fi; sh w.sh", "f() { cd safe; }; sh w.sh", "f() { cd safe; }; f; sh w.sh", "bash -c 'cd safe'; sh w.sh",
		"sh sub/r1.sh", "Rscript file.R", "php -d memory_limit=-1 x.php", "tsx watch x.js", "tsx --tsconfig tsconfig.json x.js",
		"ts-node -P tsconfig.json x.js", "deno run --config deno.json x.js", "osascript -l JavaScript x.js", "tsx file.mts",
		"bash -n +n file.sh", "bash -in file.sh", "sh nul.sh", "./nul.sh", "npx rimraf@latest data", "npm exec -- rimraf data",
		"pnpm rimraf data", "yarn rimraf data", "bun x rimraf data", "sed -Ei '' 's/A/B/' scripts/env.sh && sh scripts/env.sh",
		"ditto a scripts && sh scripts/env.sh", "tofu destroy", "helm3 uninstall x", "s5cmd rb s3://b", "pulumi down -y",
		"pypy3 file.py", "bundle exec ruby ra.rb", "poetry run ./file.sh", "watch ./file.sh", "caffeinate sh file.sh",
		"doppler run -- python file.py", "a=xxxxxxxx; "+strings.Repeat("b=\"$a$a\"; a=\"$b$b\"; ", 40)+"rm -r $a",
	)
	for name, content := range files {
		path := filepath.Join(cwd, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range denied {
		if !hookDeniesShell(t, dataDir, cwd, command) {
			if strings.HasPrefix(command, "bash l") {
				t.Errorf("passed: %s holding %q", command, files[strings.TrimPrefix(command, "bash ")])
				continue
			}
			t.Errorf("passed: %s", command)
		}
	}
	for _, command := range []string{
		"bash version.sh", "bash helpers.sh", "python3 tidy.py", "python3 tmp.py", "node tmp.mjs", "python3 words.py", "python3 gui.py",
		"perl try.pl", "sh mvnw", "sh query.sh", "(cd sub && ls) && sh run.sh", "cd \"$(git rev-parse --show-toplevel)\" && sh run.sh",
		"git checkout -b feat/x && sh run.sh", "sh deploy.sh", "sh container.sh", "python3 app.py", "sed -i s/a/b/ config.yml && python3 process.py", "unzip -o data.zip -d data && python3 process.py",
		"bash -n file.sh", "cd sub && ls; cd .. && sh run.sh",
	} {
		if hookDeniesShell(t, dataDir, cwd, command) {
			t.Errorf("ordinary command denied: %s", command)
		}
	}
}
