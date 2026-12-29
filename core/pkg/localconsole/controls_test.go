package localconsole

import (
	"os/exec"
	"testing"
)

// The buttons that carry a person's answer: their number, their state, their
// label and what the next press does say the same, also after a second press, an
// error and a lost reply. testdata/controls.mjs presses them in the page's own
// code, without a browser.
func TestAnswerButtonsSayWhatTheyDo(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("needs node to run the page's code")
	}
	out, err := exec.Command(node, "testdata/controls.mjs", "assets").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
