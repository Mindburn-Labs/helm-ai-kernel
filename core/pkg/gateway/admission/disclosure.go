package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lib/pq"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

// DisclosureEndpoint names one resource or a tree of slash-delimited resource names.
type DisclosureEndpoint struct {
	Target       string `json:"target,omitempty"`
	TargetPrefix string `json:"target_prefix,omitempty"`
}

// DisclosureRule restricts subsequent effects after a caller receives data from Source.
// A matching rule with an empty destination set permits no subsequent destination.
type DisclosureRule struct {
	Source              DisclosureEndpoint   `json:"source"`
	AllowedDestinations []DisclosureEndpoint `json:"allowed_destinations"`
}

func canonicalDisclosureTarget(target string) bool {
	if target == "" || len(target) > maxTargetBytes || !utf8.ValidString(target) ||
		strings.ContainsAny(target, "%\\?#*") || strings.IndexFunc(target, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	for part := range strings.SplitSeq(target, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (e DisclosureEndpoint) valid() bool {
	return (e.Target == "") != (e.TargetPrefix == "") && canonicalDisclosureTarget(e.Target+e.TargetPrefix)
}

func (e DisclosureEndpoint) matches(target string) bool {
	if e.Target != "" {
		return target == e.Target
	}
	return e.TargetPrefix != "" && canonicalDisclosureTarget(target) &&
		(target == e.TargetPrefix || strings.HasPrefix(target, e.TargetPrefix+"/"))
}

type disclosureRecord struct {
	rule   DisclosureRule
	raw    []byte
	digest string
	origin string // attempt that first classified the data
}

func compileDisclosureRules(rules []DisclosureRule) ([]disclosureRecord, error) {
	out := make([]disclosureRecord, 0, len(rules))
	sources := map[DisclosureEndpoint]bool{}
	for _, rule := range rules {
		if !rule.Source.valid() || sources[rule.Source] {
			return nil, errors.New("disclosure rule source must be a unique canonical target or target_prefix")
		}
		sources[rule.Source] = true
		destinations := map[DisclosureEndpoint]bool{}
		for _, d := range rule.AllowedDestinations {
			if !d.valid() || destinations[d] {
				return nil, errors.New("disclosure destination must be a unique canonical target or target_prefix within its rule")
			}
			destinations[d] = true
		}
		rule.AllowedDestinations = slices.Clone(rule.AllowedDestinations)
		raw, err := json.Marshal(rule)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		out = append(out, disclosureRecord{rule: rule, raw: raw, digest: hex.EncodeToString(sum[:])})
	}
	return out, nil
}

func (s *Service) sourceRestrictions(target, attempt string) []disclosureRecord {
	var result []disclosureRecord
	for _, r := range s.disclosureRules {
		if r.rule.Source.matches(target) {
			r.origin = attempt
			result = append(result, r)
		}
	}
	return result
}

// Every applicable rule narrows the destinations independently.
func allowsDisclosure(rules []disclosureRecord, target string) bool {
	for _, r := range rules {
		if !slices.ContainsFunc(r.rule.AllowedDestinations, func(d DisclosureEndpoint) bool { return d.matches(target) }) {
			return false
		}
	}
	return true
}

// act.sub can be a shared control-plane transport. The recipient is sub;
// the signed work binding covers a successor with a different sub.
func disclosureScopes(c Caller) []string {
	scopes := []string{"principal:" + c.PrincipalID}
	if c.Episode != nil {
		work, _ := json.Marshal([]string{c.WorkspaceID, c.Episode.WorkItemID})
		scopes = append(scopes, "work:"+string(work))
	}
	return scopes
}

// Lock the absence of a restriction too. Acquire these in the same order on
// disclosure and permit claim. The following READ COMMITTED statement sees a
// competing transaction's restriction if it acquired the lock first.
func lockDisclosureScopes(ctx context.Context, tx *sql.Tx, tenant string, scopes []string, acquiring bool) error {
	// Independent proposals can evaluate in parallel. A transaction that
	// will attach a rule to the reader takes the exclusive lock up front.
	for _, scope := range scopes {
		if _, err := tx.ExecContext(ctx, `SELECT CASE WHEN $3 THEN pg_advisory_xact_lock(k)
			ELSE pg_advisory_xact_lock_shared(k) END
			FROM (SELECT hashtextextended(json_build_array($1::text,$2::text)::text,754139) AS k) AS scope`,
			tenant, scope, acquiring); err != nil {
			return err
		}
	}
	return nil
}

func storedDisclosures(ctx context.Context, tx *sql.Tx, tenant string, scopes []string) ([]disclosureRecord, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (rule_digest) rule_digest, rule_bytes, source_attempt_id::text
		FROM authority_disclosure_restrictions JOIN authority_disclosure_sources USING (tenant_id, source_attempt_id, rule_digest)
		WHERE tenant_id=$1 AND scope=ANY($2::text[])
		ORDER BY rule_digest, source_attempt_id`, tenant, pq.Array(scopes))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []disclosureRecord
	for rows.Next() {
		var r disclosureRecord
		if err := rows.Scan(&r.digest, &r.raw, &r.origin); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(r.raw, &r.rule); err != nil {
			return nil, fmt.Errorf("stored disclosure rule: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func retainDisclosures(ctx context.Context, tx *sql.Tx, tenant string, scopes []string, rules []disclosureRecord) error {
	for _, r := range rules {
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_disclosure_restrictions
			(tenant_id, scope, rule_digest, source_attempt_id)
			SELECT $1, scope, $3, $4 FROM unnest($2::text[]) scope ORDER BY scope
			ON CONFLICT (tenant_id,scope,rule_digest) DO NOTHING`, tenant, pq.Array(scopes), r.digest, r.origin); err != nil {
			return err
		}
	}
	return nil
}

// Capture inherited restrictions on the attempt as well as the decision. Its
// arguments and results can later be returned to a different authorized reader.
func (s *Service) disclosureDecision(ctx context.Context, tx *sql.Tx, c Caller, attempt, effectType, target string, acquiring bool) (bool, error) {
	if err := s.checkPolicy(ctx, tx); err != nil {
		return false, err
	}
	scopes := disclosureScopes(c)
	if err := lockDisclosureScopes(ctx, tx, c.TenantID, scopes, acquiring); err != nil {
		return false, err
	}
	rules, err := storedDisclosures(ctx, tx, c.TenantID, scopes)
	if err != nil {
		return false, err
	}
	if err := retainDisclosures(ctx, tx, c.TenantID, []string{"attempt:" + attempt}, rules); err != nil {
		return false, err
	}
	missing := s.catalog[effectType].RequiresDisclosurePolicy && len(s.sourceRestrictions(target, attempt)) == 0
	return missing || !allowsDisclosure(rules, target), nil
}

// Before a result can leave the gateway, bind its attempt's inherited
// restrictions and any applicable source policy to the authenticated reader.
func (s *Service) discloseAttempt(ctx context.Context, tx *sql.Tx, c Caller, a Attempt, result bool) error {
	if err := s.checkPolicy(ctx, tx); err != nil {
		return err
	}
	if result {
		if err := s.retainSource(ctx, tx, c.TenantID, a); err != nil {
			return err
		}
	}
	return s.discloseStored(ctx, tx, c, []string{"attempt:" + a.ID})
}

// Retain current policy on the attempt too. A historical result first read
// under this policy must carry its restriction to later readers after restart.
func (s *Service) retainSource(ctx context.Context, tx *sql.Tx, tenant string, a Attempt) error {
	source := s.sourceRestrictions(a.Target, a.ID)
	if len(source) == 0 && s.catalog[a.EffectType].RequiresDisclosurePolicy {
		return refuse(CodePermissionDenied, contracts.ReasonInformationFlowDenied, "this resource requires a disclosure policy")
	}
	if len(source) == 0 {
		return nil
	}
	// Take the same attempt lock order as a concurrent claim before inserting
	// a snapshot for a legacy result against its foreign key.
	if _, err := tx.ExecContext(ctx, `SELECT attempt_id FROM authority_effect_attempts
		WHERE tenant_id=$1 AND attempt_id=$2 FOR KEY SHARE`, tenant, a.ID); err != nil {
		return err
	}
	for _, r := range source {
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_disclosure_sources(tenant_id,source_attempt_id,rule_digest,rule_bytes)
			VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, tenant, a.ID, r.digest, r.raw); err != nil {
			return err
		}
	}
	return retainDisclosures(ctx, tx, tenant, []string{"attempt:" + a.ID}, source)
}

func (s *Service) discloseStored(ctx context.Context, tx *sql.Tx, c Caller, attempts []string) error {
	if c.PrincipalID == "" {
		return errors.New("a disclosure requires an authenticated recipient")
	}
	rules, err := storedDisclosures(ctx, tx, c.TenantID, attempts)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}
	scopes := disclosureScopes(c)
	if err := lockDisclosureScopes(ctx, tx, c.TenantID, scopes, true); err != nil {
		return err
	}
	return retainDisclosures(ctx, tx, c.TenantID, scopes, rules)
}

// Keep List's repeatable-read page and watermark. Record all its recipients'
// restrictions in one write transaction before releasing the page.
func (s *Service) disclosePage(ctx context.Context, c Caller, page []Attempt) error {
	if len(page) == 0 {
		return nil
	}
	return s.inTenant(ctx, c.TenantID, func(tx *sql.Tx) error {
		if err := s.checkPolicy(ctx, tx); err != nil {
			return err
		}
		attempts := make([]string, 0, len(page))
		for _, a := range page {
			attempts = append(attempts, "attempt:"+a.ID)
			if a.LatestObservation != nil {
				if err := s.retainSource(ctx, tx, c.TenantID, a); err != nil {
					return err
				}
			}
		}
		return s.discloseStored(ctx, tx, c, attempts)
	})
}
