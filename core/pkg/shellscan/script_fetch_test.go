package shellscan

import "testing"

// A file a script brings from elsewhere and then runs is not one that was read.
func TestScanRefusesToRunWhatAScriptFetched(t *testing.T) {
	dir := writeScanFiles(t, map[string]string{"build.sh": "make all\n", "tool/run.sh": "echo run\n", "dist/check.sh": "echo check\n"})
	for text, want := range map[string]bool{
		"gh repo clone o/tool\nsh tool/install.sh":                                  true,
		"gh repo clone o/tool /tmp/t\nsh /tmp/t/install.sh":                         true,
		"gh release download v1 -p install.sh\nsh install.sh":                       true,
		"gh release download v1 --dir=/tmp/r\nsh /tmp/r/install.sh":                 true,
		"git clone https://example.test/o/t /tmp/t --depth 1\nsh /tmp/t/install.sh": true,
		"git clone --depth 1 https://example.test/o/t.git\nsh t/install.sh":         true,
		"git clone git@example.test:o/t.git --depth 1\nsh t/install.sh":             true,
		"git clone \"$URL\" /tmp/t\nsh /tmp/t/install.sh":                           true,
		"aws s3 cp s3://b/install.sh .\nsh install.sh":                              true,
		"aws s3 cp s3://b/x/run.sh tool/\nsh tool/run.sh":                           true,
		"aws s3 sync s3://b/s /tmp/s --delete-not\nsh /tmp/s/i.sh":                  true,
		"tar -C /tmp/t -xzf a.tgz\nsh /tmp/t/install.sh":                            true,
		"tar -xzf a.tgz --directory /tmp/t\nsh /tmp/t/install.sh":                   true,
		"cd /tmp\ngunzip i.sh.gz\nsh i.sh":                                          true,

		"git clone ../other /tmp/t\nsh build.sh":                               false,
		"gh release upload v1 dist/a.tgz\nsh build.sh":                         false,
		"gh pr view 1\nsh build.sh":                                            false,
		"gh repo clone o/other\nsh tool/run.sh":                                false,
		"aws s3 cp dist s3://b/dist --recursive --exclude x\nsh dist/check.sh": false,
		"tar -czf dist.tgz -C dist .\nsh dist/check.sh":                        false,
		"gzip -k notes.txt\nsh build.sh":                                       false,
	} {
		if got, reason := scriptDecides(t, dir, text); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
}

func TestScanReadsTheMethodOfAWebRequest(t *testing.T) {
	dir := t.TempDir()
	const url = " https://api.example.test/v1/projects/1"
	for text, want := range map[string]bool{
		"curl -sX DELETE" + url: true, "curl -fsSX DELETE" + url: true, "curl -kX delete" + url: true,
		"curl -sXDELETE" + url: true, "curl -X DELETE" + url: true, "curl --request DELETE" + url: true,
		"curl --request=DELETE" + url: true, "wget --method DELETE" + url: true, "wget --method=DELETE" + url: true,

		"curl -sX POST -d DELETE" + url: false, "curl -s" + url + " -o DELETE": false, "wget --method GET" + url: false,
		"curl -sH 'X-Method: DELETE'" + url: false,
	} {
		if got, reason := scriptDecides(t, dir, text); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
}

func TestScanFollowsAListThatIsReadIntoAnArray(t *testing.T) {
	dir := t.TempDir()
	for text, want := range map[string]bool{
		"mapfile -t files < <(find data -type f)\nrm \"${files[@]}\"":            true,
		"readarray -t files < <(ls data)\nrm -f \"${files[@]}\"":                 true,
		"mapfile -d '' files < <(find data -type f -print0)\nrm \"${files[@]}\"": true,
		"read -ra files <<< \"$(ls data)\"\nrm \"${files[@]}\"":                  true,

		"mapfile -t files < <(find data -type f)\nwc -l \"${files[@]}\"": false,
		"read -r file < name.txt\nrm \"$file\"":                          false,
		"rm data/{a,b}.log":                                              false,
	} {
		if got, reason := scriptDecides(t, dir, text); got != want {
			t.Errorf("script %q: decide = %v (%s), want %v", text, got, reason, want)
		}
	}
}
