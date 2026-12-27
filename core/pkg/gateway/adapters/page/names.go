package page

import (
	"context"
	"database/sql"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// mostPublishes is our own limit for one site in an hour.
const mostPublishes = 30

// checkSite refuses a site whose organization the gateway never set up for this
// tenant, and a site that publishes without pause. It notes whether the tenant
// holds the site's name: two tenants can each have an organization of one name.
func (a *Adapter) checkSite(ctx context.Context, tenant string, c *change) error {
	return a.inTenant(ctx, tenant, func(tx *sql.Tx) error {
		var ours bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_provisions WHERE tenant_id = $1 AND org_ref = $2)`,
			tenant, "org:"+c.site).Scan(&ours); err != nil {
			return err
		}
		if !ours {
			return adapters.Refuse(contracts.ReasonInsufficientPrivilege, "site %s belongs to no organization of this tenant", c.site)
		}
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_page_names
			WHERE tenant_id = $1 AND name = $2 AND released_at IS NULL)`, tenant, "page/"+c.site).Scan(&c.holds); err != nil {
			return err
		}
		switch c.effect.EffectType {
		case Detach:
			var held bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authority_page_names
				WHERE tenant_id = $1 AND name = $2 AND released_at IS NULL)`, tenant, "host/"+c.host).Scan(&held); err != nil {
				return err
			}
			if !held {
				return adapters.Refuse(contracts.ReasonPreconditionFailed, "%s is not attached to this site", c.host)
			}
			return nil
		case Publish:
		default:
			return nil
		}
		// One that is on its way counts, or whose outcome nobody knows: two that are
		// sent at once each see the other.
		var recent int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM authority_effect_attempts
			WHERE tenant_id = $1 AND effect_type = $2 AND target = $3 AND attempt_id::text <> $4
				AND (outcome = 'SUCCEEDED' OR outcome IS NULL AND state IN ('DISPATCHING', 'DISPATCHED', 'UNKNOWN', 'ESCALATED_TO_HUMAN'))
				AND updated_at > now() - interval '1 hour'`,
			tenant, Publish, c.effect.Target, c.effect.Invocation.AttemptID).Scan(&recent); err != nil {
			return err
		}
		if recent >= mostPublishes {
			return adapters.Refuse(contracts.ReasonPreconditionFailed, "this site was published %d times within an hour", recent)
		}
		return nil
	})
}

// hold makes the site, and the host when there is one, this tenant's own, and
// marks each with this attempt. A name is held once across all tenants, by an
// index that row security does not narrow. The bucket alone could not promise
// that: the control plane can delete from it, and a deleted record would leave
// the name to whoever asks next.
func (a *Adapter) hold(ctx context.Context, inv *adapters.Invocation, c *change) error {
	names := []string{"page/" + c.site}
	if c.host != "" {
		names = append(names, "host/"+c.host)
	}
	return a.inTenant(ctx, inv.TenantID, func(tx *sql.Tx) error {
		for _, name := range names {
			if _, err := tx.ExecContext(ctx, `INSERT INTO authority_page_names (tenant_id, name, attempt_id)
				VALUES ($1, $2, $3::uuid) ON CONFLICT DO NOTHING`, inv.TenantID, name, inv.AttemptID); err != nil {
				return err
			}
			marked, err := tx.ExecContext(ctx, `UPDATE authority_page_names SET attempt_id = $3::uuid
				WHERE tenant_id = $1 AND name = $2 AND released_at IS NULL`, inv.TenantID, name, inv.AttemptID)
			if err != nil {
				return err
			}
			if ours, err := marked.RowsAffected(); err != nil {
				return err
			} else if ours == 0 {
				return adapters.Refuse(contracts.ReasonInsufficientPrivilege, "%s belongs to someone else", name)
			}
		}
		return nil
	})
}

// release lets another tenant take a host that this attempt detached. A later
// attempt on the host has marked it as its own, and then it stays held.
func (a *Adapter) release(ctx context.Context, inv *adapters.Invocation, hostName string) error {
	return a.inTenant(ctx, inv.TenantID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE authority_page_names SET released_at = now()
			WHERE tenant_id = $1 AND name = $2 AND attempt_id = $3::uuid AND released_at IS NULL`, inv.TenantID, "host/"+hostName, inv.AttemptID)
		return err
	})
}

func (a *Adapter) inTenant(ctx context.Context, tenant string, fn func(*sql.Tx) error) error {
	tx, err := a.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
