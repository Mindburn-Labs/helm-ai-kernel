package admission

// Whose passkeys count while Config.OwnerAssertionRequired is on: the one rule
// behind an approval, a connect link and the operator's list.
//
// quantum_posture: verifies kept classical ECDSA P-256 and Ed25519 WebAuthn
// assertions again (verifySigned); no post-quantum claim is made.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters/provision"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

// credentialRooted reports whether a person stands behind the passkey's
// enrolment: the operator confirmed it, it signed its own enrolment at the
// tenant's genesis, or it is in a provision plan that a passkey signed which
// counts by this same rule.
//
// The gateway's own database account writes the passkeys, the attempts and the
// approvals, so a row that says "approved" is no evidence. The query only finds
// the way from the passkey to its root, once; rooted then verifies every kept
// signature on it again. What cannot be read or does not verify does not count,
// and helm-gateway confirm-passkey is the way back for an honest owner.
//
// A signed yes stays one. A plan that its owner signed and then stopped before it
// was applied still vouches for the passkey it enrols, if somebody writes that
// row by hand: only a row that the same account writes says it was stopped.
func credentialRooted(ctx context.Context, tx *sql.Tx, tenantID string, id []byte) (bool, error) {
	way, err := enrolmentsBehind(ctx, tx, tenantID, id)
	if err != nil {
		return false, err
	}
	return rooted(tenantID, id, way), nil
}

// enrolment is a passkey with what the tenant keeps of the act that enrolled it.
type enrolment struct {
	passkey   provision.EnrolledCredential
	confirmed bool
	// signed is the assertion behind the enrolment: the passkey's own at genesis,
	// or the earlier passkey's over the plan's approval.
	signed OwnerAssertion
	// The plan's attempt, as its approval digest covers it. All zero at genesis.
	attemptID string
	content   []byte
	quote     []byte
	expiresAt time.Time
}

// enrolmentsBehind reads the passkey and every one before it that its enrolment
// leads to, by credential id. An attempt has one approval, so there is one way.
// UNION, not UNION ALL, ends the walk when rows form a circle.
func enrolmentsBehind(ctx context.Context, tx *sql.Tx, tenantID string, id []byte) (map[string]enrolment, error) {
	rows, err := tx.QueryContext(ctx, `WITH RECURSIVE way(credential_id, attempt_id) AS (
			SELECT credential_id, enrolled_attempt_id FROM authority_principal_credentials
			WHERE tenant_id = $1 AND credential_id = $2
			UNION
			SELECT c.credential_id, c.enrolled_attempt_id FROM way w
			JOIN authority_approvals p ON p.tenant_id = $1 AND p.attempt_id = w.attempt_id
			JOIN authority_principal_credentials c ON c.tenant_id = $1 AND c.credential_id = p.owner_credential_id
		)
		SELECT c.credential_id, c.principal_id, c.alg, c.public_key_spki, c.rp_id, c.enrolled_by = 'genesis',
			EXISTS (SELECT 1 FROM authority_confirmed_passkeys k WHERE k.tenant_id = $1 AND k.credential_id = c.credential_id),
			COALESCE(p.owner_credential_id, c.credential_id),
			COALESCE(p.owner_authenticator_data, c.genesis_authenticator_data),
			COALESCE(p.owner_client_data_json, c.genesis_client_data_json),
			COALESCE(p.owner_signature, c.genesis_signature),
			COALESCE(a.attempt_id::text, ''), t.arguments, a.quote, a.approval_expires_at
		FROM way w
		JOIN authority_principal_credentials c ON c.tenant_id = $1 AND c.credential_id = w.credential_id
		LEFT JOIN authority_approvals p ON p.tenant_id = $1 AND p.attempt_id = w.attempt_id
		LEFT JOIN authority_effect_attempts a ON a.tenant_id = $1 AND a.attempt_id = w.attempt_id AND a.effect_type = $3
		LEFT JOIN authority_attempt_contents t ON t.tenant_id = $1 AND t.attempt_id = a.attempt_id`,
		tenantID, id, effectargs.AuthorityProvision)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	way := map[string]enrolment{}
	for rows.Next() {
		var e enrolment
		var expires sql.NullTime
		if err := rows.Scan(&e.passkey.ID, &e.passkey.PrincipalID, &e.passkey.Alg, &e.passkey.PublicKeySPKI, &e.passkey.RPID, &e.passkey.Genesis,
			&e.confirmed, &e.signed.CredentialID, &e.signed.AuthenticatorData, &e.signed.ClientDataJSON, &e.signed.Signature,
			&e.attemptID, &e.content, &e.quote, &expires); err != nil {
			return nil, err
		}
		e.expiresAt = expires.Time
		way[string(e.passkey.ID)] = e
	}
	return way, rows.Err()
}

// rooted walks from the passkey to its root and verifies each step. It is pure,
// and takes every enrolment out of way as it passes, so a circle ends uncounted.
func rooted(tenantID string, id []byte, way map[string]enrolment) bool {
	for {
		e, ok := way[string(id)]
		delete(way, string(id))
		switch {
		case !ok:
			return false
		case e.confirmed:
			return true
		case e.passkey.Genesis:
			_, _, err := verifySigned(e.passkey.Credential, e.signed, GenesisChallengeV1(tenantID, e.passkey.PrincipalID, e.passkey.ID))
			return err == nil
		}
		earlier, ok := way[string(e.signed.CredentialID)]
		if !ok || e.enrolledBy(tenantID, earlier.passkey) != nil {
			return false
		}
		id = earlier.passkey.ID
	}
}

// enrolledBy verifies that earlier signed the plan that enrols this passkey, for
// this person.
func (e enrolment) enrolledBy(tenantID string, earlier provision.EnrolledCredential) error {
	plan, err := e.signedPlan(tenantID, earlier)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(plan.Principals, func(p effectargs.PlanPrincipal) bool {
		return p.ID == e.passkey.PrincipalID && slices.ContainsFunc(p.Credentials, e.passkey.Same)
	}) {
		return errors.New("the plan does not enrol this passkey for this person")
	}
	return nil
}

// signedPlan is the plan of the attempt, once the passkey by has verifiably signed
// it. The kept content alone says what was signed: the approval digest is computed
// from it again, with the target it names, and the challenge from that, for the
// person whose passkey by is. No stored digest, challenge or decision is read.
//
// The approval digest does not name the effect type, so an act of another type
// over the same bytes would have the same one. The plan names its type itself,
// in the signed bytes, and ParsePlan refuses another.
func (e enrolment) signedPlan(tenantID string, by provision.EnrolledCredential) (*effectargs.Plan, error) {
	plan, err := effectargs.ParsePlan(effectargs.AuthorityProvision, e.content)
	if err != nil {
		return nil, err
	}
	var quote []Amount
	if err := json.Unmarshal(e.quote, &quote); err != nil {
		return nil, err
	}
	target, argument := sha256.Sum256([]byte(plan.OrgRef)), sha256.Sum256(e.content)
	digest := ApprovalDigestV1(e.attemptID, target[:], argument[:], quote, e.expiresAt)
	if _, _, err := verifySigned(by.Credential, e.signed, OwnerChallengeV1(tenantID, by.PrincipalID, e.attemptID, digest)); err != nil {
		return nil, err
	}
	return plan, nil
}

var errPlanUnsigned = errors.New("no kept signature proves who approved the plan")

// planSignedBy returns the provision plan of an attempt that person signed with a
// passkey that counts, or errPlanUnsigned.
func planSignedBy(ctx context.Context, tx *sql.Tx, tenantID, attemptID, person string) (*effectargs.Plan, error) {
	e := enrolment{attemptID: attemptID}
	var expires sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT p.owner_credential_id, p.owner_authenticator_data, p.owner_client_data_json, p.owner_signature,
			t.arguments, a.quote, a.approval_expires_at
		FROM authority_effect_attempts a
		JOIN authority_approvals p USING (tenant_id, attempt_id)
		JOIN authority_attempt_contents t USING (tenant_id, attempt_id)
		WHERE a.tenant_id = $1 AND a.attempt_id = $2::uuid`, tenantID, attemptID).Scan(
		&e.signed.CredentialID, &e.signed.AuthenticatorData, &e.signed.ClientDataJSON, &e.signed.Signature, &e.content, &e.quote, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errPlanUnsigned
	}
	if err != nil {
		return nil, err
	}
	e.expiresAt = expires.Time
	way, err := enrolmentsBehind(ctx, tx, tenantID, e.signed.CredentialID)
	if err != nil {
		return nil, err
	}
	signer := way[string(e.signed.CredentialID)].passkey
	if signer.PrincipalID != person || !rooted(tenantID, signer.ID, way) {
		return nil, errPlanUnsigned
	}
	plan, err := e.signedPlan(tenantID, signer)
	if err != nil {
		return nil, errors.Join(errPlanUnsigned, err)
	}
	return plan, nil
}
