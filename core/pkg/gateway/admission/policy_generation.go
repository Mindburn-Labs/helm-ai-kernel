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
const permitWriterProtocol = 3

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

// ownerPasskeysBinding ends the binding of a gateway with
// Config.OwnerAssertionRequired, as migration 28 writes it.
const ownerPasskeysBinding = ":owner-passkeys"

func policyBinding(generation int64, rules []disclosureRecord, ownerPasskeys bool) (string, error) {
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
	binding := fmt.Sprintf("%d:%d:%s", permitWriterProtocol, generation, digest)
	if ownerPasskeys {
		binding += ownerPasskeysBinding
	}
	return binding, nil
}

// ErrRuntimeRoleTooWide is RequireOwnerPasskeys' refusal of the gateway's own
// database account.
var ErrRuntimeRoleTooWide = errors.New("the gateway's database account could stand in for an owner's passkey")

// RequireOwnerPasskeys makes Config.OwnerAssertionRequired hold for the whole
// database: from its return on, every gateway without the setting, and every
// older binary, is refused by its policy binding. serve calls it at the start
// and, until it succeeded once, at each readiness check. It does nothing when
// the setting is off, and nothing twice in one process, so that a gateway that
// still runs does not undo the operator's DropPasskeyRequirement.
//
// It refuses with ErrRuntimeRoleTooWide, and records nothing, where the
// gateway's own database account, or any role it is a member of and could SET
// ROLE to, could confirm a passkey, turn the requirement off, or put a table of
// its own in the place of the gateway's: the owner's key would then stop nobody
// who holds that account. The account is the login too: one that a connection
// option narrows to another role takes its own back with RESET ROLE. A trigger
// counts too, because its function runs inside the schema owner's own command.
// Until this succeeded once in this process, checkPolicy refuses.
func (s *Service) RequireOwnerPasskeys(ctx context.Context) error {
	if !s.cfg.OwnerAssertionRequired || s.passkeysRequired.Load() {
		return nil
	}
	// The gateway names its tables without their schema. An account changes its own
	// default search_path, which outlives whoever changed it, but not one that the
	// connection sets. This comes first and names pg_catalog, because such a path
	// can also put a function of its own in the place of the ones asked below.
	var pathFrom string
	if err := s.db.QueryRowContext(ctx, `SELECT source FROM pg_catalog.pg_settings WHERE name OPERATOR(pg_catalog.=) 'search_path'`).Scan(&pathFrom); err != nil {
		return fmt.Errorf("read where the gateway's search_path comes from: %w", err)
	}
	if pathFrom != "client" {
		return fmt.Errorf("%w: its search_path is not set by the connection (it comes from: %s), and the account may change its own default; set PGOPTIONS=\"-c search_path=SCHEMA\" for serve, or search_path in its database URL", ErrRuntimeRoleTooWide, pathFrom)
	}
	var tables, schemas sql.NullString
	if err := s.db.QueryRowContext(ctx, `WITH account AS (SELECT oid FROM pg_roles
			WHERE pg_has_role(current_user, oid, 'MEMBER') OR pg_has_role(session_user, oid, 'MEMBER'))
		SELECT (SELECT string_agg(relname, ', ' ORDER BY relname) FROM pg_class c
				WHERE c.oid IN ('authority_confirmed_passkeys'::regclass, 'gateway_policy_generation'::regclass)
				AND EXISTS (SELECT 1 FROM account r WHERE r.oid = c.relowner OR has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE')
					OR has_table_privilege(r.oid, c.oid, 'DELETE, TRUNCATE, TRIGGER'))),
			(SELECT string_agg(nspname, ', ' ORDER BY nspname) FROM pg_namespace n
				WHERE n.nspname = ANY (current_schemas(false))
				AND EXISTS (SELECT 1 FROM account r WHERE r.oid = n.nspowner OR has_schema_privilege(r.oid, n.oid, 'CREATE')))`).Scan(&tables, &schemas); err != nil {
		return fmt.Errorf("read the rights of the gateway's database account: %w", err)
	}
	if tables.Valid {
		return fmt.Errorf("%w: it may change %s, and may only read them; use the grants of this release's chart", ErrRuntimeRoleTooWide, tables.String)
	}
	if schemas.Valid {
		return fmt.Errorf("%w: it may create tables in the schemas %s of its search_path, and so hide the gateway's own; take CREATE away from it and from PUBLIC there", ErrRuntimeRoleTooWide, schemas.String)
	}
	if _, err := s.db.ExecContext(ctx, `SELECT gateway_require_owner_passkeys()`); err != nil {
		return fmt.Errorf("require the owners' passkeys: %w", err)
	}
	s.passkeysRequired.Store(true)
	return nil
}

// DropPasskeyRequirement turns it off for the whole database, with the schema
// owner's connection. Gateways that still have the setting on are then the ones
// refused, and one that starts turns it on again: take the setting away first.
func DropPasskeyRequirement(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `UPDATE gateway_policy_generation SET owner_passkeys_required = false WHERE singleton`)
	return err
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

// CheckPolicyTx is CheckPolicy inside tx, for a change that must not outlive the
// policy it is made under: the policy keeps until tx ends.
func (s *Service) CheckPolicyTx(ctx context.Context, tx *sql.Tx) error {
	return s.checkPolicy(ctx, tx)
}

func (s *Service) checkPolicy(ctx context.Context, db policyQuery) error {
	// The database may record the requirement since long, and still nobody has
	// looked at the account of this process.
	if s.cfg.OwnerAssertionRequired && !s.passkeysRequired.Load() {
		return refuse(CodeFailedPrecondition, contracts.ReasonAuthorityChanged, "this gateway has not checked yet that its database account cannot stand in for an owner's passkey")
	}
	var active sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT gateway_lock_policy_binding()`).Scan(&active); err != nil {
		return err
	}
	if !active.Valid || active.String != s.policyBinding {
		return refuse(CodeFailedPrecondition, contracts.ReasonAuthorityChanged, "gateway policy generation, protocol, digest or owner-passkey requirement differs from the active policy")
	}
	return nil
}
