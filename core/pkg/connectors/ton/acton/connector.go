package acton

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/effects"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/proofgraph"
)

type Connector struct {
	runner       Runner
	defaultP0    P0Ceilings
	defaultGrant *contracts.SandboxGrant
	graph        *proofgraph.Graph
	seq          atomic.Uint64
}

type Config struct {
	Runner       Runner
	DefaultP0    P0Ceilings
	SandboxGrant *contracts.SandboxGrant
}

func NewConnector(cfg Config) *Connector {
	p0 := cfg.DefaultP0
	if p0.AllowedActonVersions == nil && p0.AllowedTolkCompilerVersions == nil {
		p0 = DefaultP0Ceilings()
	}
	return &Connector{
		runner:       cfg.Runner,
		defaultP0:    p0,
		defaultGrant: cfg.SandboxGrant,
		graph:        proofgraph.NewGraph(),
	}
}

func (c *Connector) Execute(ctx context.Context, permit *effects.EffectPermit, toolName string, params map[string]any) (any, error) {
	if permit == nil {
		return nil, fmt.Errorf("ton.acton: permit is required")
	}
	if permit.ConnectorID != ConnectorID {
		return nil, fmt.Errorf("ton.acton: permit connector_id %q does not match %q", permit.ConnectorID, ConnectorID)
	}
	action, ok := ResolveAction(toolName, params)
	if !ok {
		env := c.fallbackEnvelopeForUnknown(toolName, params, permit)
		receipt, err := NewPreDispatchReceipt(env, deny(ReasonUnknownCommand, "unknown Acton action"))
		if err == nil {
			_ = c.appendProofNode(proofgraph.NodeTypeIntent, receipt)
		}
		return receipt, err
	}
	effectIndex, ok := intParam(params, "effect_index", 0)
	if !ok {
		env := c.fallbackEnvelopeForAction(action, params, permit)
		receipt, err := NewPreDispatchReceipt(env, deny(ReasonArgvRejected, "effect_index must be a non-negative int"))
		if err == nil {
			_ = c.appendProofNode(proofgraph.NodeTypeIntent, receipt)
		}
		return receipt, err
	}
	env, err := NewEnvelope(params, action, permit.IntentHash, effectIndex)
	if err != nil {
		env = c.fallbackEnvelopeForAction(action, params, permit)
		receipt, receiptErr := NewPreDispatchReceipt(env, deny(reasonFromError(err, ReasonArgvRejected), err.Error()))
		if receiptErr == nil {
			_ = c.appendProofNode(proofgraph.NodeTypeIntent, receipt)
		}
		return receipt, receiptErr
	}
	// A call whose envelope has no hash would run and leave no receipt.
	if _, err := env.Hash(); err != nil {
		return nil, fmt.Errorf("ton.acton: the call cannot be recorded: %w", err)
	}
	authorityErr := c.bindAuthority(permit, params, env)
	grant, bindingErr := c.boundSandboxGrant(permit, params, env)
	if bindingErr != nil {
		return c.refuse(env, deny(reasonFromError(bindingErr, ReasonSandboxGrantRequired), bindingErr.Error()))
	}
	if authorityErr != nil {
		return c.refuse(env, deny(ReasonArgvRejected, authorityErr.Error()))
	}
	manifest := scriptManifestFromParams(params)
	decision := EvaluatePolicy(env, c.defaultP0, grant, manifest)
	_ = c.appendProofNode(proofgraph.NodeTypeIntent, env)
	if !decision.Dispatch {
		receipt, err := NewPreDispatchReceipt(env, decision)
		if err == nil {
			_ = c.appendProofNode(proofgraph.NodeTypeAttestation, receipt)
		}
		return receipt, err
	}
	expectedShapeHash, _ := stringParam(params, "expected_output_shape_hash")
	receipt, err := c.runner.Run(ctx, env, grant, expectedShapeHash)
	if err != nil {
		return nil, err
	}
	_ = c.appendProofNode(proofgraph.NodeTypeEffect, receipt)
	return receipt, nil
}

func (c *Connector) boundSandboxGrant(permit *effects.EffectPermit, params map[string]any, env *ActonCommandEnvelope) (*contracts.SandboxGrant, error) {
	declaredHash, declaredRef := env.SandboxGrantHash, env.SandboxGrantRef
	env.SandboxGrantHash, env.SandboxGrantRef = "", "" // a refusal must not name a grant that nothing checked
	if _, ok := params["sandbox_grant"]; ok {
		return nil, fmt.Errorf("%s: caller supplied sandbox_grant is not trusted", ReasonSandboxGrantRequired)
	}
	if c.defaultGrant == nil {
		return nil, fmt.Errorf("%s: connector sandbox grant is not configured", ReasonSandboxGrantRequired)
	}
	sealed, err := c.defaultGrant.Seal()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReasonSandboxGrantRequired, err)
	}
	boundHash := strings.TrimSpace(permit.EvidenceBindings["sandbox_grant_hash"])
	if boundHash == "" {
		return nil, fmt.Errorf("%s: permit missing sandbox_grant_hash binding", ReasonSandboxGrantRequired)
	}
	if boundHash != sealed.GrantHash {
		return nil, fmt.Errorf("%s: permit sandbox_grant_hash mismatch", ReasonSandboxGrantRequired)
	}
	if declaredHash != "" && declaredHash != boundHash {
		return nil, fmt.Errorf("%s: envelope sandbox_grant_hash mismatch", ReasonSandboxGrantRequired)
	}
	if declaredRef != "" && declaredRef != c.defaultGrant.GrantID {
		return nil, fmt.Errorf("%s: sandbox_grant_ref is not the connector's grant", ReasonSandboxGrantRequired)
	}
	env.SandboxGrantHash, env.SandboxGrantRef = boundHash, c.defaultGrant.GrantID
	return c.defaultGrant, nil
}

// bindAuthority checks that the permit is for this action, and fills the
// envelope's policy hash and approval from the permit and its ceilings hash from
// the connector's configuration. A request cannot set them. If it carries
// ceilings, or names another value, the call is refused: ignoring the field
// would hide that it has no effect.
func (c *Connector) bindAuthority(permit *effects.EffectPermit, params map[string]any, env *ActonCommandEnvelope) error {
	policy, approval, ceilings := env.PolicyHash, env.ApprovalRef, env.P0CeilingsHash
	env.PolicyHash = permit.PolicyHash
	env.ApprovalRef = strings.TrimSpace(permit.EvidenceBindings["approval_ref"])
	env.P0CeilingsHash = c.defaultP0.Hash()
	if permit.Scope.AllowedAction != string(env.ActionURN) {
		return fmt.Errorf("permit action %q does not authorize %q", permit.Scope.AllowedAction, env.ActionURN)
	}
	if _, ok := params["p0_ceilings"]; ok {
		return fmt.Errorf("caller supplied p0_ceilings are not trusted")
	}
	if ceilings != "" && ceilings != env.P0CeilingsHash {
		return fmt.Errorf("p0_ceilings_hash is not the hash of the connector's ceilings")
	}
	if policy != "" && policy != env.PolicyHash {
		return fmt.Errorf("policy_hash is not the one the permit carries")
	}
	if approval != "" && approval != env.ApprovalRef {
		return fmt.Errorf("approval_ref is not the one the permit binds")
	}
	return nil
}

// refuse records a call that is not dispatched and returns its receipt.
func (c *Connector) refuse(env *ActonCommandEnvelope, decision PolicyDecision) (any, error) {
	receipt, err := NewPreDispatchReceipt(env, decision)
	if err == nil {
		_ = c.appendProofNode(proofgraph.NodeTypeIntent, env)
		_ = c.appendProofNode(proofgraph.NodeTypeAttestation, receipt)
	}
	return receipt, err
}

func (c *Connector) appendProofNode(t proofgraph.NodeType, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	seq := c.seq.Add(1)
	_, err = c.graph.Append(t, data, ConnectorID, seq)
	return err
}

func scriptManifestFromParams(params map[string]any) *ScriptManifest {
	if raw, ok := params["script_manifest"]; ok && raw != nil {
		data, err := json.Marshal(raw)
		if err == nil {
			var manifest ScriptManifest
			if json.Unmarshal(data, &manifest) == nil {
				return &manifest
			}
		}
	}
	if path, ok := stringParam(params, "script_manifest_path"); ok && path != "" {
		manifest, err := LoadScriptManifest(path)
		if err == nil {
			return manifest
		}
	}
	return nil
}

func (c *Connector) fallbackEnvelopeForUnknown(toolName string, params map[string]any, permit *effects.EffectPermit) *ActonCommandEnvelope {
	env := c.fallbackEnvelopeForAction(ActionVersion, params, permit)
	env.ActionURN = ActionURN(toolName)
	env.RiskClass = RiskT3
	env.Argv = []string{"acton"}
	return env
}

func (c *Connector) fallbackEnvelopeForAction(action ActionURN, params map[string]any, permit *effects.EffectPermit) *ActonCommandEnvelope {
	spec, ok := commandSpecs[action]
	if !ok {
		spec = CommandSpec{URN: action, RiskClass: RiskT3, ExecutorKind: ExecutorDigital}
	}
	commandID, _ := stringParam(params, "command_id")
	if commandID == "" {
		commandID = deterministicID(permit.IntentHash, string(action), 0)
	}
	return &ActonCommandEnvelope{
		SchemaVersion:    CommandSchemaVersion,
		ConnectorID:      ConnectorID,
		CommandID:        commandID,
		TenantID:         fallbackString(params, "tenant_id", "local"),
		WorkspaceID:      fallbackString(params, "workspace_id", "local"),
		Principal:        fallbackString(params, "principal", permit.IssuerID),
		ActionURN:        action,
		RiskClass:        spec.RiskClass,
		EffectClass:      spec.EffectClass,
		ExecutorKind:     ExecutorDigital,
		ProjectRoot:      fallbackString(params, "project_root", "."),
		ManifestPath:     fallbackString(params, "manifest_path", "Acton.toml"),
		Network:          spec.Network,
		Argv:             []string{"acton", spec.ActonSubcommand},
		PolicyHash:       permit.PolicyHash,
		P0CeilingsHash:   c.defaultP0.Hash(),
		IdempotencyKey:   DeriveIdempotencyKey(permit.IntentHash, string(action), 0),
		CreatedAtLamport: uint64Param(params, "created_at_lamport", 1),
	}
}
