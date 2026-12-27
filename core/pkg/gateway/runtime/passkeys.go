package runtime

// The operator's steps for HELM_GATEWAY_OWNER_ASSERTION_REQUIRED. Like
// activate-policy they run with the schema owner's connection.
//
// quantum_posture: names classical WebAuthn credentials by their id; no
// post-quantum claim.

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
)

// unconfirmedPasskeys prints the enrolled passkeys of every tenant that count
// for nothing while the setting is on.
func unconfirmedPasskeys(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: helm-gateway unconfirmed-passkeys")
	}
	return withDatabase(getenv, func(db *sql.DB) error {
		passkeys, err := admission.UnconfirmedPasskeys(ctx, db)
		if err != nil {
			return fmt.Errorf("list the passkeys: %w", err)
		}
		if len(passkeys) == 0 {
			fmt.Fprintln(stderr, "a person stands behind every enrolled passkey: nothing to confirm")
			return nil
		}
		table := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(table, "TENANT\tPERSON\tCREDENTIAL\tSITE\tENROLLED\tPLAN ATTEMPT")
		for _, p := range passkeys {
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", p.TenantID, p.PrincipalID, base64.RawURLEncoding.EncodeToString(p.CredentialID),
				p.RPID, p.EnrolledAt.UTC().Format(time.RFC3339), p.AttemptID)
		}
		return table.Flush()
	})
}

// confirmPasskey makes one passkey count.
func confirmPasskey(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	fs := flag.NewFlagSet("confirm-passkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "", "the tenant the passkey is enrolled in")
	credential := fs.String("credential", "", "the passkey's credential id, as unconfirmed-passkeys prints it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := base64.RawURLEncoding.DecodeString(*credential)
	if err != nil || len(id) == 0 || *tenant == "" || fs.NArg() != 0 {
		return errors.New("usage: helm-gateway confirm-passkey --tenant T --credential ID")
	}
	return withDatabase(getenv, func(db *sql.DB) error {
		person, err := admission.ConfirmPasskey(ctx, db, *tenant, id)
		if err != nil {
			return fmt.Errorf("confirm a passkey: %w", err)
		}
		fmt.Fprintf(stderr, "confirmed the passkey of %s in tenant %s\n", person, *tenant)
		return nil
	})
}

// dropPasskeyRequirement lets the gateways of this database run without the
// setting again.
func dropPasskeyRequirement(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: helm-gateway drop-passkey-requirement")
	}
	return withDatabase(getenv, func(db *sql.DB) error {
		if err := admission.DropPasskeyRequirement(ctx, db); err != nil {
			return fmt.Errorf("drop the passkey requirement: %w", err)
		}
		fmt.Fprintf(stderr, "this database no longer requires owners' passkeys; a gateway that starts with %s on requires them again\n", envOwnerAssertionRequired)
		return nil
	})
}

// withDatabase runs an operator's step on the gateway's database.
func withDatabase(getenv func(string) string, step func(*sql.DB) error) error {
	db, err := openDatabase(getenv)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return step(db)
}
