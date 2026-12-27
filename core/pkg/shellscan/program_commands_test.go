package shellscan

import (
	"testing"
)

// programsDecide checks programs that a script file holds, by whether starting
// each is refused.
func programsDecide(t *testing.T, start, file string, programs map[string]bool) {
	t.Helper()
	for text, want := range programs {
		dir := writeScanFiles(t, map[string]string{file: text + "\n"})
		if got := ClassifyAt(start+" "+file, dir); got.Decide != want {
			t.Errorf("%s %q: decide = %v (%s), want %v", start, text, got.Decide, got.Reason, want)
		}
	}
}

// A string of a program is read as what it holds when the program runs.
func TestScanReadsTheEscapesInTheStringsOfAProgram(t *testing.T) {
	programsDecide(t, "python3", "p.py", map[string]bool{
		`import subprocess; subprocess.run("cd app\nrm -rf data", shell=True)`:                        true,
		`import subprocess; subprocess.run("set -e\nrm -rf data\n", shell=True)`:                      true,
		`import subprocess; subprocess.run('set -e\nrm -rf data\n', shell=True)`:                      true,
		`import os; os.system("echo hi\ngit reset --hard")`:                                           true,
		`import os; os.system("sh -c \"rm -rf data\"")`:                                               true,
		`import subprocess; subprocess.run(["bash", "-c", "# clean\nrm -rf data"])`:                   true,
		`import subprocess; open("x.sh", "w").write("rm -rf data\n"); subprocess.run(["sh", "x.sh"])`: true,

		`import subprocess; subprocess.run("cd app\nmake all\n", shell=True)`:     false,
		`import subprocess; subprocess.run(["grep", "-E", r"a\nrm -rf data"])`:    false,
		`import subprocess; subprocess.run("grep -E \"rm -rf\" log", shell=True)`: false,
		`import subprocess; subprocess.run(["sed", "s/\\/x/", "a.txt"])`:          false,
	})
	programsDecide(t, "node", "p.js", map[string]bool{
		`require("child_process").execSync("cd app\nrm -rf data")`:            true,
		"require('child_process').execSync(`cd app\\nrm -rf data`)":           true,
		`require("child_process").execSync("cd app\nls -la\n")`:               false,
		"require('child_process').execSync(String.raw`grep '\\nrm -rf x' y`)": false,
	})
	programsDecide(t, "ruby", "p.rb", map[string]bool{
		`system("cd app\nrm -rf data")`: true,
		`system('grep "\nrm -rf" log')`: false,
	})
}

// A command given as a list is one command also when some of its words are not
// known, or when the program keeps its first word in a function of its own.
func TestScanReadsAnArgumentListWithWordsThatAreNotKnown(t *testing.T) {
	programsDecide(t, "python3", "p.py", map[string]bool{
		`import subprocess, sys; subprocess.run(["git", "-C", sys.argv[1], "reset", "--hard"])`:                   true,
		`import subprocess; subprocess.run(["git", "push", "origin", branch, "--force"])`:                         true,
		`import subprocess; subprocess.run(["find", d, "-delete"])`:                                               true,
		`import subprocess; subprocess.run(["docker", "compose", "-f", f, "down", "-v"])`:                         true,
		`import subprocess; subprocess.run(["aws", "--region", r, "ec2", "terminate-instances", "--ids", i])`:     true,
		`import subprocess; subprocess.run(["docker", "exec", name, "rm", "-rf", "/data"])`:                       true,
		`import subprocess` + "\n" + `def git(*a): subprocess.run(["git", *a])` + "\n" + `git("reset", "--hard")`: true,
		`import subprocess` + "\n" + `def git(*a): subprocess.run(["git", *a])` + "\n" + `git("clean", "-fdx")`:   true,

		`import subprocess; subprocess.run(["git", "-C", repo, "status", "--short"])`:                                                  false,
		`import subprocess; subprocess.run(["git", "push", "origin", branch])`:                                                         false,
		`import subprocess; subprocess.run(["find", d, "-name", "*.py"])`:                                                              false,
		`import subprocess; subprocess.run(["docker", "compose", "-f", f, "up", "-d"])`:                                                false,
		`import subprocess; subprocess.run(["rm", path])`:                                                                              false,
		`import subprocess` + "\n" + `def git(*a): subprocess.run(["git", *a])` + "\n" + `git("log", "--oneline"); git("add", "-A")`:   false,
		`import subprocess; subprocess.run(["python3", script, "--delete", name]); print("removed", name, "from", folder, "and more")`: false,
	})
	programsDecide(t, "node", "p.js", map[string]bool{
		`const { execFileSync } = require("child_process"); execFileSync("git", ["-C", process.argv[2], "reset", "--hard"])`:          true,
		`const { execFileSync } = require("child_process"); const git = (...a) => execFileSync("git", a); git("push", "--force")`:     true,
		`const { execFileSync } = require("child_process"); execFileSync("git", ["-C", process.argv[2], "log", "-1"])`:                false,
		`const { execFileSync } = require("child_process"); const git = (...a) => execFileSync("git", a); git("push", "origin", "x")`: false,
	})
}

// A program that has a shell remove what a pattern or a listing gives is judged
// as a shell script with that line.
func TestScanReadsARemovalOfManyFilesInAProgram(t *testing.T) {
	programsDecide(t, "python3", "p.py", map[string]bool{
		`import os; os.system("rm data/*")`:                                    true,
		`import subprocess; subprocess.run("rm -f data/*.log", shell=True)`:    true,
		`import os; os.system("find data -type f | xargs rm")`:                 true,
		`import os; os.system("rm data/a.log")`:                                false,
		`import subprocess; subprocess.run(["ls", "data/*"]); print("rm: ok")`: false,
	})
	programsDecide(t, "node", "p.js", map[string]bool{
		`require("child_process").execSync("rm data/*")`:      true,
		`require("child_process").execSync("rm dist/app.js")`: false,
	})
}

func TestScanKnowsMoreWaysOfAProgramToDelete(t *testing.T) {
	programsDecide(t, "python3", "p.py", map[string]bool{
		`import sh; sh.rm("-rf", "data")`: true,
		`from google.cloud import storage; storage.Client().bucket("b").delete(force=True)`:         true,
		`client.resource_groups.begin_delete("rg")`:                                                 true,
		`import redis; redis.Redis().flushall()`:                                                    true,
		`import boto3; boto3.resource("s3").Bucket("b").delete()`:                                   true,
		`import urllib.request as u; u.urlopen(u.Request("https://example.test", method="delete"))`: true,
		`seen = {}; seen.pop("a"); names = set(); names.discard("b"); frame.drop(columns=["c"])`:    false,
		`from pymongo import MongoClient; MongoClient().db.users.drop()`:                            true,
		`import redis; redis.Redis().get("a")`:                                                      false,
	})
	programsDecide(t, "bun", "p.ts", map[string]bool{
		"import { $ } from 'bun'; await $`rm -rf data`": true,
		"import { $ } from 'bun'; await $`ls data`":     false,
	})
	programsDecide(t, "node", "p.mjs", map[string]bool{
		`import spawn from "cross-spawn"; spawn.sync("rm", ["-rf", "data"])`:      true,
		`import { deleteSync } from "del"; deleteSync("data")`:                    true,
		`await axios({ method: "delete", url })`:                                  true,
		`await supabase.from("users").delete().eq("id", 1)`:                       true,
		`await client.flushAll()`:                                                 true,
		`const m = new Map(); m.delete("a"); await fetch(url, { method: "get" })`: false,
	})
}
