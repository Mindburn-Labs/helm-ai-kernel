package admission

import (
	"context"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
)

func TestPolicyWriterMustMatchInstalledGeneration(t *testing.T) {
	db, mock, err := sqlmock.New()
	must(t, err)
	defer db.Close()
	svc := &Service{db: db, policyBinding: "current"}
	for _, binding := range []string{"current", "superseded"} {
		mock.ExpectQuery("SELECT gateway_lock_policy_binding").WillReturnRows(sqlmock.NewRows([]string{"binding"}).AddRow(binding))
		err := svc.CheckPolicy(context.Background())
		if binding == "current" {
			must(t, err)
		} else {
			wantRefusal(t, "superseded replica", err, CodeFailedPrecondition, contracts.ReasonAuthorityChanged)
		}
	}
	must(t, mock.ExpectationsWereMet())
}

func TestClaimRefusesSupersededPolicy(t *testing.T) {
	if got := claimRefusal(claimInput{}); got != "" {
		t.Fatal(got)
	}
	if got := claimRefusal(claimInput{PolicyChanged: true}); got != contracts.ReasonAuthorityChanged {
		t.Fatalf("superseded permit: %q", got)
	}
}
