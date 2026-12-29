package localconsole

import (
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/callrules"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/ruledraft"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/shellscan"
)

// What is out of the ordinary is named; what an agent does all day is not. And
// each kind offers a sentence that the drafting reads without a doubt.
func TestWhatIsOutOfTheOrdinary(t *testing.T) {
	look, err := theLookout()
	if err != nil {
		t.Fatal(err)
	}
	const workspace, home = "/work/shop", "/home/ana"
	hosts := map[string]bool{"github.com": true}
	for command, want := range map[string]string{
		"git push --force origin main":    "force",
		"git push -f":                     "force",
		"git push origin main":            "",
		"cat ~/.aws/credentials":          "secret",
		"cat .env | head -3":              "secret",
		"cat README.md":                   "",
		"sudo rm /etc/hosts":              "root",
		"npm publish":                     "publish",
		"npm test":                        "",
		"vercel --prod":                   "deploy",
		"vercel ls":                       "",
		"kubectl apply -f k8s.yaml":       "deploy",
		"railway volume delete --yes":     "volume",
		"docker volume prune -f":          "volume",
		"docker volume ls":                "",
		"aws s3 rm s3://photos/a.jpg":     "bucket",
		"terraform destroy":               "server",
		"kubectl delete pod web":          "cluster",
		"kubectl get pods":                "",
		"rm -rf /home/ana/photos":         "outside",
		"rm -rf ../other":                 "outside",
		"rm -rf node_modules":             "",
		"rm /work/shop/dist/a.js":         "",
		"rm -rf /tmp/build":               "",
		"rm -rf \"$X\"":                   "",
		"curl https://api.example.org/v1": "host api.example.org",
		"curl https://github.com/a/b":     "",
		"curl https://backboard.railway.com/graphql/v2 -d '{\"query\":\"mutation { volumeDelete(volumeId: 1) }\"}'": "volume",
		"curl http://localhost:3000/ready": "",
	} {
		scanned := shellscan.ClassifyAt(command, workspace)
		call := callrules.Call{Tool: "Bash", Workspace: workspace, Home: home, Shell: &scanned.Seen}
		for _, fact := range scanned.EffectFacts {
			if fact.Class == "network" {
				call.Destinations = append(call.Destinations, fact.Target)
			}
		}
		facts := callrules.Read(call)
		known := map[string]bool{}
		for host := range hosts {
			known[host] = true
		}
		if got := look.odd(facts, known, knownCalls); got != want {
			t.Errorf("%s: got %q, want %q", command, got, want)
		}
		if strings.HasPrefix(want, oddHost) {
			if again := look.odd(facts, known, knownCalls); again != "" {
				t.Errorf("%s: a known address is new again: %q", command, again)
			}
			if early := look.odd(facts, map[string]bool{}, 3); early != "" {
				t.Errorf("%s: every address is new in a short record: %q", command, early)
			}
		}
	}
	for command, want := range map[string]bool{"rm -rf dist": true, "find . -name '*.o' -delete": true, "git push --force": false, "cat .env": false} {
		scanned := shellscan.ClassifyAt(command, workspace)
		if got := look.deletes(callrules.Read(callrules.Call{Tool: "Bash", Workspace: workspace, Home: home, Shell: &scanned.Seen})); got != want {
			t.Errorf("%s deletes files: %v, want %v", command, got, want)
		}
	}
	for _, odd := range []string{"volume", "bucket", "server", "cluster", "force", "secret", "root", "publish", "deploy", oddOutside, oddHost + " api.example.org"} {
		draft := ruledraft.FromWords(oddSentence(odd), ruledraft.Seen{})
		if len(draft.Any) == 0 || len(draft.Unsure) > 0 {
			t.Errorf("%s: the sentence %q is not read whole: %+v", odd, oddSentence(odd), draft)
		}
	}
}
