package runtime

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

const envDisclosurePolicyFile = "HELM_GATEWAY_INFORMATION_FLOW_POLICY_FILE"
const envPolicyGeneration = "HELM_GATEWAY_POLICY_GENERATION"
const maxDisclosurePolicyBytes = 64 * 1024

//go:embed disclosure_policy.schema.json
var disclosureSchemaJSON string
var disclosureSchema = jsonschema.MustCompileString("urn:helm:gateway:disclosure-policy", disclosureSchemaJSON)

// The gateway reads the operator's mount once during startup. Only this local
// schema is compiled. The mounted data cannot add schema references.
func disclosureRulesFromEnv(getenv func(string) string) ([]admission.DisclosureRule, error) {
	path := strings.TrimSpace(getenv(envDisclosurePolicyFile))
	if path == "" {
		return nil, nil
	}
	raw, err := readBounded(path, maxDisclosurePolicyBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envDisclosurePolicyFile, err)
	}
	rules, err := parseDisclosureRules(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", envDisclosurePolicyFile, err)
	}
	return rules, nil
}

func parseDisclosureRules(raw []byte) ([]admission.DisclosureRule, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("the disclosure policy must be UTF-8")
	}
	if err := effectargs.CheckNoDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	if err := disclosureSchema.Validate(value); err != nil {
		return nil, err
	}
	var rules []admission.DisclosureRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, err
	}
	return rules, nil
}
