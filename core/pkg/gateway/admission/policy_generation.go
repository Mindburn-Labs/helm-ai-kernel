package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// Advance the protocol when the binary's enforcement semantics change.
const permitWriterProtocol = 2

func disclosurePolicyDigest(rules []disclosureRecord) (string, error) {
	doc := make([]json.RawMessage, 0, len(rules))
	for _, rule := range rules {
		doc = append(doc, rule.raw)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func policyBinding(generation int64, rules []disclosureRecord) (string, error) {
	if generation < 0 {
		return "", errors.New("policy generation must be positive")
	}
	if generation == 0 {
		generation = 1
	}
	digest, err := disclosurePolicyDigest(rules)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d:%s", permitWriterProtocol, generation, digest), nil
}

// ActivatePolicy advances the cluster generation once using the schema owner's
// connection. Reinstalling an older policy still creates a fresh generation.
func ActivatePolicy(ctx context.Context, db *sql.DB, expected int64, rules []DisclosureRule) (int64, error) {
	if expected < 1 {
		return 0, errors.New("expected policy generation must be positive")
	}
	compiled, err := compileDisclosureRules(rules)
	if err != nil {
		return 0, err
	}
	digest, err := disclosurePolicyDigest(compiled)
	if err != nil {
		return 0, err
	}
	var next int64
	err = db.QueryRowContext(ctx, `UPDATE gateway_policy_generation
		SET generation=generation+1, writer_protocol=$2, policy_sha256=$3
		WHERE singleton AND generation=$1 RETURNING generation`, expected, permitWriterProtocol, digest).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("active policy generation differs from expected %d", expected)
	}
	return next, err
}

type policyQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// CheckPolicy reports whether this replica can issue or consume permits.
func (s *Service) CheckPolicy(ctx context.Context) error {
	return s.checkPolicy(ctx, s.db)
}

func (s *Service) checkPolicy(ctx context.Context, db policyQuery) error {
	var active sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT gateway_lock_policy_binding()`).Scan(&active); err != nil {
		return err
	}
	if !active.Valid || active.String != s.policyBinding {
		return refuse(CodeFailedPrecondition, contracts.ReasonAuthorityChanged, "gateway policy generation, protocol, or digest differs from the active policy")
	}
	return nil
}
