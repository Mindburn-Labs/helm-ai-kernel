package runtime

import (
	"testing"
)

// Each kind of work has connections of its own: acts, stops, and the calls to
// the providers of connected accounts.
func TestStopsAndProviderCallsHaveConnectionsBesideTheActs(t *testing.T) {
	d, err := openDatabases(func(string) string { return "postgres://gateway@127.0.0.1:1/ledger" })
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	acts, fences, accounts := d.acts.Stats().MaxOpenConnections, d.fences.Stats().MaxOpenConnections, d.accounts.Stats().MaxOpenConnections
	if acts < 36 || fences < 1 || accounts < 1 || acts+fences+accounts != 44 {
		t.Fatalf("%d connections for acts, %d for stops and %d for providers: want at least 36 for acts, a limit on each, and the 44 the changelog names",
			acts, fences, accounts)
	}
}
