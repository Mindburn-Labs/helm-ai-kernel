package runtime

// The approval digest names no effect type: the attempt id stands for it. A
// person who compares what a screen shows with the digest is told by the
// arguments which act it is, because each effect type's arguments carry a
// constant of its own.
//
// quantum_posture: reads schemas; no cryptography.

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts/actuators"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/evmwallet/evm"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/github"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/lift"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/page"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/reassignment"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/sandbox"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/tonacton"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/modelgw"
)

type noChain struct{}

func (noChain) FindTransaction(context.Context, string, string) (tonacton.ChainTx, error) {
	return tonacton.ChainTx{}, nil
}

// everyAdapter is each adapter of this repository with all it can declare, by
// the directory under pkg/gateway it is in. None is called.
func everyAdapter(t *testing.T) map[string]adapters.Adapter {
	t.Helper()
	db, err := sql.Open("postgres", "")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	t.Cleanup(func() { _ = db.Close() })
	plans, err := provision.New(db)
	must(err)
	grants, err := reassignment.New(db)
	must(err)
	sandboxes, err := sandbox.New([]sandbox.Backend{{Name: "docker", ValidateRuntime: func(string) error { return nil },
		Open: func(ctx context.Context, _ string) (actuators.Provider, context.Context, error) { return nil, ctx, nil }}})
	must(err)
	ton, err := tonacton.New(tonacton.Config{Binary: "/acton", WorkspaceRoot: "/work", Chain: noChain{}, Isolation: []string{"/isolate"}})
	must(err)
	wallet, err := evmwallet.New(evmwallet.Config{DB: db, ChainID: 97, Nodes: []string{"https://node.example"}, Tokens: []evm.Address{{1}}, MaxFeeGwei: 1})
	must(err)
	return map[string]adapters.Adapter{"adapters/github": github.New(), "adapters/provision": plans, "adapters/reassignment": grants,
		"adapters/sandbox": sandboxes, "adapters/tonacton": ton, "modelgw": modelgw.NewAdapter(),
		"adapters/evmwallet": wallet, "adapters/lift": new(lift.Adapter), "adapters/page": new(page.Adapter)}
}

func TestEveryEffectTypeIsNamedInItsSignedArguments(t *testing.T) {
	all := everyAdapter(t)
	// An adapter somebody adds is asked too.
	if err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return err
		}
		source, err := os.ReadFile(path) // #nosec G304 -- this repository's own source
		if err != nil {
			return err
		}
		dir := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(path)), "../")
		if _, known := all[dir]; !known && strings.Contains(string(source), ") Declarations() []adapters.Declaration {") {
			t.Errorf("%s declares effect types, and this test does not ask it", dir)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	named := map[string]string{} // the constant, and the effect type it names
	name := func(effectType, constant string) {
		if other, taken := named[constant]; taken || constant == "" {
			t.Errorf("the arguments of %s and %s carry the same constant %q", effectType, other, constant)
		}
		named[constant] = effectType
	}
	for _, adapter := range all {
		for _, d := range adapter.Declarations() {
			if d.EffectType == effectargs.ModelInference {
				continue // has no published schema; below
			}
			var schema struct {
				Required             []string
				AdditionalProperties *bool
				Properties           struct {
					Schema struct{ Const string }
				}
			}
			if err := json.Unmarshal(d.ArgumentSchema, &schema); err != nil {
				t.Errorf("%s: %v", d.EffectType, err)
				continue
			}
			if !slices.Contains(schema.Required, "schema") || schema.AdditionalProperties == nil || *schema.AdditionalProperties {
				t.Errorf("%s: its arguments need not say which act they are for", d.EffectType)
			}
			name(d.EffectType, schema.Properties.Schema.Const)
		}
	}
	if len(named) < 20 {
		t.Fatalf("only %d effect types were asked", len(named))
	}

	// This effect type has its constant in code and not in a schema.
	for effectType, c := range map[string]struct {
		target string
		args   map[string]any
	}{
		effectargs.ModelInference: {"openai/gpt", map[string]any{"schema": "model.inference.v1", "api": effectargs.APIOpenAIResponses, "route": "openai/gpt",
			"request_sha256": strings.Repeat("a", 64), "input_bytes": 1, "max_output_tokens": 1, "stream": false}},
	} {
		constant := c.args["schema"].(string)
		name(effectType, constant)
		for _, schema := range []any{constant, constant + "x", nil} {
			if c.args["schema"] = schema; schema == nil {
				delete(c.args, "schema")
			}
			raw, err := json.Marshal(c.args)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := effectargs.Validate(effectType, c.target, raw); (err == nil) != (schema == constant) {
				t.Errorf("%s with the schema %v: %v", effectType, schema, err)
			}
		}
	}
}
