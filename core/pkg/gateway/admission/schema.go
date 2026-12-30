package admission

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/store/tenantrls"
)

//go:embed schema/*.sql
var schemaFiles embed.FS

// Tables are the gateway's own tables, each under forced row security with
// the kernel's tenant policy. The authority rows (mandates.Tables) are
// migrated in the same step.
var Tables = []string{
	"authority_counters",
	"authority_effect_attempts",
	"authority_attempt_contents",
	"authority_distinct_values",
	"authority_permits",
	"authority_exposures",
	"authority_postings",
	"authority_observations",
	"authority_approvals",
	"authority_token_replay",
	"authority_provisions",
	"authority_model_calls",
	"authority_model_replays",
	"authority_provision_limits",
	"authority_reassignment_work",
	"authority_reassignment_grants",
	"authority_reassignment_members",
	"authority_recovery_fences",
	"authority_recovery_scopes",
	"authority_recovery_members",
	"authority_recovery_checkpoints",
	"authority_receipt_chains",
	"authority_receipts",
	"authority_principal_credentials",
	"authority_disclosure_sources",
	"authority_disclosure_restrictions",
	"authority_projection_scopes",
	"authority_projection_bindings",
	"authority_connections",
	"authority_confirmed_passkeys",
	"authority_page_names",
	"authority_ended_episodes",
	"authority_chain_sends",
}

// migration is one version of the gateway schema.
type migration struct {
	version int
	name    string
	ddl     func() (string, error)
}

var migrations = []migration{
	{1, "authority rows and admission", func() (string, error) {
		return withRowSecurity(mandates.SchemaDDL(), "schema/001_admission.sql", Tables[:8])
	}},
	{2, "approvals and single-use tokens", func() (string, error) {
		return withRowSecurity("", "schema/002_decisions.sql", Tables[8:10])
	}},
	{3, "dispatch claim fence", func() (string, error) {
		return withRowSecurity("", "schema/003_dispatch.sql", nil)
	}},
	{4, "idempotent stops", func() (string, error) {
		return withRowSecurity("", "schema/004_stops.sql", nil)
	}},
	{5, "provisioning: principal external subjects and the applied plans", func() (string, error) {
		return withRowSecurity(mandates.SchemaDDL(), "schema/005_provisions.sql", []string{"authority_provisions"})
	}},
	{6, "step-up proof on approvals", func() (string, error) {
		return withRowSecurity("", "schema/006_step_up.sql", nil)
	}},
	{7, "model-call settlement and replay", func() (string, error) {
		return withRowSecurity("", "schema/007_model_calls.sql", []string{"authority_model_calls", "authority_model_replays"})
	}},
	{8, "worker episodes on attempts", func() (string, error) {
		return withRowSecurity("", "schema/008_episodes.sql", nil)
	}},
	{9, "durable provision limit membership", func() (string, error) {
		return withRowSecurity("", "schema/009_provision_limits.sql", []string{"authority_provision_limits"})
	}},
	{10, "unique provider evidence per attempt", func() (string, error) {
		return withRowSecurity("", "schema/010_observation_evidence.sql", nil)
	}},
	{11, "fence legacy model gateway writers", func() (string, error) {
		return withRowSecurity("", "schema/011_model_writer_fence.sql", nil)
	}},
	{12, "governed retained work reassignment grants", func() (string, error) {
		return withRowSecurity("", "schema/012_reassignment_grants.sql", Tables[13:16])
	}},
	{13, "scoped provider recovery dispatch holds", func() (string, error) {
		// Name the new tables explicitly. Positional slices drift when older
		// migrations insert tables into the shared registry. Also retain the
		// original-attempt membership protection missing from migration 12's
		// older positional slice, including on an upgrade from schema 12.
		return withRowSecurity("", "schema/013_provider_recovery.sql", []string{
			"authority_reassignment_members",
			"authority_recovery_fences",
			"authority_recovery_scopes",
			"authority_recovery_members",
			"authority_recovery_checkpoints",
		})
	}},
	{14, "exact recovery CP version lineage", func() (string, error) {
		return withRowSecurity("", "schema/014_recovery_version_lineage.sql", nil)
	}},
	{15, "signed decision receipt chains", func() (string, error) {
		return withRowSecurity("", "schema/015_receipts.sql", []string{"authority_receipt_chains", "authority_receipts"})
	}},
	{16, "signed outcome receipts", func() (string, error) {
		return withRowSecurity("", "schema/016_outcome_receipts.sql", nil)
	}},
	{17, "owner passkeys and verified owner assertions", func() (string, error) {
		return withRowSecurity("", "schema/017_owner_credentials.sql", []string{"authority_principal_credentials"})
	}},
	{18, "durable disclosure restrictions", func() (string, error) {
		return withRowSecurity("", "schema/018_disclosure_restrictions.sql", []string{"authority_disclosure_sources", "authority_disclosure_restrictions"})
	}},
	{19, "fence permit writers and claims by policy generation", func() (string, error) {
		return withRowSecurity("", "schema/019_permit_policy_generation.sql", nil)
	}},
	{20, "bind approved projections across work items", func() (string, error) {
		return withRowSecurity("", "schema/020_projection_scopes.sql", []string{"authority_projection_scopes"})
	}},
	{21, "retain exact projection descriptors and owner provenance", func() (string, error) {
		return withRowSecurity("", "schema/021_projection_bindings.sql", []string{"authority_projection_bindings"})
	}},
	{22, "index unresolved rolling budget exposure", func() (string, error) {
		return withRowSecurity("", "schema/022_open_window_exposures.sql", nil)
	}},
	{23, "require projection and rolling-exposure aware permit writers", func() (string, error) {
		return withRowSecurity("", "schema/023_permit_writer_protocol.sql", nil)
	}},
	{24, "one attempt per act that must not repeat", func() (string, error) {
		return withRowSecurity("", "schema/024_once_keys.sql", nil)
	}},
	{25, "accounts owners connect", func() (string, error) {
		return withRowSecurity("", "schema/025_connections.sql", []string{"authority_connections"})
	}},
	{26, "find the mandates below one", func() (string, error) {
		return withRowSecurity("", "schema/026_mandate_children.sql", nil)
	}},
	{27, "record which budget a limit continues", func() (string, error) {
		return withRowSecurity("", "schema/027_limit_continues.sql", nil)
	}},
	{28, "require owners' passkeys for a whole database, and keep who asked for a connect link", func() (string, error) {
		return withRowSecurity("", "schema/028_owner_passkeys_required.sql", []string{"authority_confirmed_passkeys"})
	}},
	{29, "enrol a genesis passkey only with its tenant", func() (string, error) {
		return withRowSecurity("", "schema/029_genesis_with_its_tenant.sql", nil)
	}},
	{30, "who holds a public site or host name", func() (string, error) {
		return withRowSecurity("", "schema/030_page_names.sql", []string{"authority_page_names"})
	}},
	{31, "record which attempt ended a stop", func() (string, error) {
		return withRowSecurity("", "schema/031_lift_attempts.sql", nil)
	}},
	{32, "episodes whose session is over", func() (string, error) {
		return withRowSecurity("", "schema/032_ended_episodes.sql", []string{"authority_ended_episodes"})
	}},
	{33, "find the acts of a work item and the dropped nodes of a plan", func() (string, error) {
		return withRowSecurity("", "schema/033_work_attempts.sql", nil)
	}},
	{34, "one signed chain transaction per attempt", func() (string, error) {
		return withRowSecurity("", "schema/034_chain_sends.sql", []string{"authority_chain_sends"})
	}},
}

// HeadVersion is the schema version this binary serves.
func HeadVersion() int { return migrations[len(migrations)-1].version }

func withRowSecurity(prefix, file string, tables []string) (string, error) {
	body, err := schemaFiles.ReadFile(file)
	if err != nil {
		return "", err
	}
	var ddl strings.Builder
	ddl.WriteString(prefix)
	ddl.WriteString("\n")
	ddl.Write(body)
	for _, table := range tables {
		ddl.WriteString("\n")
		ddl.WriteString(tenantrls.DDL(table))
	}
	return ddl.String(), nil
}

const journalDDL = `CREATE TABLE IF NOT EXISTS gateway_schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

// Migrate applies every migration the database has not recorded, each in one
// transaction with its journal row, serialized across concurrent migrators by
// an advisory lock. It refuses a database newer than this binary.
func Migrate(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("gateway migration requires a database")
	}
	if _, err := db.ExecContext(ctx, journalDDL); err != nil {
		return fmt.Errorf("create gateway migration journal: %w", err)
	}
	for _, m := range migrations {
		if err := apply(ctx, db, m); err != nil {
			return fmt.Errorf("gateway migration %d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

func apply(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// One migrator at a time: the key is arbitrary but fixed.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7510002)`); err != nil {
		return err
	}
	var latest int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM gateway_schema_migrations`).Scan(&latest); err != nil {
		return err
	}
	if latest > HeadVersion() {
		return fmt.Errorf("database is at gateway schema version %d, newer than this binary's %d; refusing to migrate", latest, HeadVersion())
	}
	if latest >= m.version {
		return nil
	}
	ddl, err := m.ddl()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO gateway_schema_migrations (version, name) VALUES ($1, $2)`, m.version, m.name); err != nil {
		return err
	}
	return tx.Commit()
}

// SchemaVersion returns the newest version the database records, 0 when the
// journal does not exist.
func SchemaVersion(ctx context.Context, db *sql.DB) (int, error) {
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('gateway_schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var version int
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM gateway_schema_migrations`).Scan(&version)
	return version, err
}
