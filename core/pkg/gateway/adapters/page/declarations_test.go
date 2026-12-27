package page

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// The approval digest covers the arguments and not the effect type, so what an
// owner signed for one act must be no arguments of another.
func TestNoActTakesTheArgumentsOfAnother(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	arguments := map[string]string{
		Publish: fmt.Sprintf(`{"schema":"helm.page.release.publish.v1","release":%q,"expected_release":""}`, digest),
		Close:   fmt.Sprintf(`{"schema":"helm.page.site.close.v1","expected_release":%q}`, digest),
		Attach:  fmt.Sprintf(`{"schema":"helm.domain.host.attach.v1","host":"mara.example","name":"mara","release":%q}`, digest),
		Detach:  `{"schema":"helm.domain.host.detach.v1","host":"mara.example"}`,
	}
	if len(declarations) != len(arguments) {
		t.Fatalf("%d acts are declared, and %d are tried", len(declarations), len(arguments))
	}
	for _, d := range declarations {
		schema, err := adapters.CompileArgumentSchema(d)
		if err != nil {
			t.Fatal(err)
		}
		for act, args := range arguments {
			if err := schema.Validate([]byte(args)); (err == nil) != (act == d.EffectType) {
				t.Errorf("%s takes the arguments of %s: %v", d.EffectType, act, err)
			}
			unnamed := `{` + args[strings.Index(args, ",")+1:]
			if schema.Validate([]byte(unnamed)) == nil {
				t.Errorf("%s takes arguments that name no act: %s", d.EffectType, unnamed)
			}
		}
	}
}
