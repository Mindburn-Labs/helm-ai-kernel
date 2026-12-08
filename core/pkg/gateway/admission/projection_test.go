package admission

import "testing"

func TestProjectionDestinationRequiresDeclaredTextField(t *testing.T) {
	for _, tc := range []struct {
		declared, selected string
		want               bool
	}{
		{"body", "body", true},
		{"body", "head", false},
		{"", "body", false},
		{"", "", false},
	} {
		if got := projectionDestination(tc.declared, tc.selected); got != tc.want {
			t.Errorf("declared %q, selected %q: got %t", tc.declared, tc.selected, got)
		}
	}
}
