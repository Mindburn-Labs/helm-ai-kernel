package runtime

import (
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
)

func TestStopsHaveConnectionsBesideTheActs(t *testing.T) {
	var cfg admission.Config
	db, err := openDatabases(func(string) string { return "postgres://gateway@127.0.0.1:1/ledger" }, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if cfg.Fences == nil {
		t.Fatal("stops share the connections of the acts")
	}
	defer func() { _ = cfg.Fences.Close() }()
	if a, f := db.Stats().MaxOpenConnections, cfg.Fences.Stats().MaxOpenConnections; a < 1 || f < 1 || a+f > 48 {
		t.Fatalf("%d connections for acts and %d for stops: want a limit on both, and two gateways under 100", a, f)
	}
}
