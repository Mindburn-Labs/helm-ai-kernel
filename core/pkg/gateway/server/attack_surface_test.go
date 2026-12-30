package server

// The attack surface of helm-gateway against a hostile Control Plane
// (helm-tracker#433): every RPC and HTTP route, and what the holder of the
// issuer key can do with it while HELM_GATEWAY_OWNER_ASSERTION_REQUIRED is on.
// The routes are read from the protobuf descriptors and the gateway's source,
// so a route without an entry here fails the test, and so does an entry whose
// route or proof is gone.
//
// quantum_posture: reads descriptors and source; no cryptography.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// exposure is what one route gives the holder of the issuer key.
type exposure struct {
	// can is what it does with the route and no passkey.
	can string
	// limit is what it cannot do there, and proofs are the tests that show it.
	limit  string
	proofs []string
}

const effectAPI, adminAPI, trailAPI = "EffectGatewayService/", "AuthorityAdminService/", "ActivityTrailService/"

// readsEverything: a read token names any tenant and any workspace.
const readsEverything = "read it in any tenant and workspace"

var attackSurface = map[string]exposure{
	// The effect API.
	effectAPI + "Propose": {
		can: "propose as any agent, service or human of any tenant, in any workspace, and so act inside every mandate and budget the owner approved, " +
			"choose what the owner is asked to approve, and apply a plan that only narrows: lower a term, drop a node, disable an agent",
		limit: "no plan that widens, and no second budget: another key, workspace, episode or principal of the seat counts against the same limit, " +
			"as does a node dropped and brought back; no act as an organization, a team or a seat; no first limit in a unit and no lower risk class through a plan. " +
			"No limit bounds a tenant it founded itself, one with a window lets out up to twice its value around the window's end, and where the adapter reads no amounts the limits count its own number",
		proofs: []string{"TestPostgresIssuerSpendsNoMoreThanTheSeatsBudget", "TestPostgresIssuerCannotNarrowAndThenWiden",
			"TestPostgresIssuerKeepsNoBudgetThroughANewPlan", "TestPostgresIssuerGrantsNoReassignment",
			"TestPostgresIssuerCannotActAsAnOrganizationUnit", "TestPostgresIssuerNarrowsNoSpentBudgetAway",
			"TestPostgresIssuerNarrowsNoMandateStopAway", "TestPostgresIssuerWinsNoRaceForTheLastUnit",
			"TestPostgresANarrowingPlanOpensNoUnitTheOwnerDidNotLimit", "TestPostgresAPlanDoesNotLowerTheDeclaredClass",
			"TestPostgresAPlanThatOnlyLooksNarrowerIsNotApplied", "TestPostgresWhatALimitDoesNotBound"},
	},
	effectAPI + "Approve": {
		can: "carry a human's approval, and choose the moment and the screen that human signs at: one press for a false screen approves " +
			"whatever was signed, a plan that enrols another passkey included, and the owner cannot take that one passkey back, only disable the person",
		limit: "no approval without that human's assertion over that attempt, once, by a passkey that a person stands behind, at any gateway of the database",
		proofs: []string{"TestPostgresIssuerApprovesNothingTheOwnerDidNot", "TestPostgresAPasskeyIsOneHumansInOneTenant", "TestPostgresIssuerCannotRelayAnAssertion",
			"TestPostgresIssuerSendsOneApprovalOnce", "TestPostgresOwnerAssertionRefusalsOnTheWire", "TestPostgresAPasskeyNoPersonEnrolledApprovesNothing",
			"TestPostgresAGatewayWithoutTheSettingDoesNothingBesideOneWithIt", "TestPostgresNoTokenMakesAHuman"},
	},
	effectAPI + "Reject": {
		can:    "reject any waiting attempt in a human's name: work is refused, not widened",
		limit:  "a rejection releases nothing that was sent",
		proofs: []string{"TestPostgresIssuerReleasesNothingThatMayHaveHappened"},
	},
	effectAPI + "Cancel": {
		can:    "cancel any attempt that has not been sent",
		limit:  "an attempt that may have been sent keeps its amount, and a cancelled one keeps its distinct value's place",
		proofs: []string{"TestPostgresIssuerReleasesNothingThatMayHaveHappened", "TestPostgresIssuerCancelsNoRecipientIntoTheLimit"},
	},
	effectAPI + "Dispatch": {
		can:   "send any admitted attempt while its permit lasts, when it chooses",
		limit: "one approval sends one effect, and a stop of the tenant, of the agent that acts or of the person who approved, once it has answered, holds back every act that has not left: only a request already on its way to the provider arrives",
		proofs: []string{"TestPostgresIssuerSendsOneApprovalOnce", "TestPostgresIssuerCannotOutrunOrLiftAStop", "TestPostgresWhatTheIssuerStillDoes",
			"TestPostgresAnApprovalEndsWithItsPerson", "TestPostgresNothingClaimedIsAppliedAfterAStop"},
	},
	effectAPI + "Observe": {
		can:    "have the gateway read a sent effect back, or never ask",
		limit:  "the outcome is the provider's: an unknown one keeps its amount",
		proofs: []string{"TestPostgresIssuerReleasesNothingThatMayHaveHappened"},
	},
	effectAPI + "GetAttempt":         {can: readsEverything},
	effectAPI + "GetAttemptContent":  {can: readsEverything + ", the arguments and the owner's challenge included"},
	effectAPI + "ListAttempts":       {can: readsEverything},
	effectAPI + "GetAttemptReceipts": {can: readsEverything},
	effectAPI + "ExportReceiptChain": {can: readsEverything + ", and withhold it from the owner"},
	effectAPI + "GetStopOutcome":     {can: readsEverything},
	effectAPI + "Stop": {
		can:    "stop anything in any tenant: a denial of service",
		limit:  "a later, shorter stop does not end an earlier one",
		proofs: []string{"TestPostgresIssuerCannotOutrunOrLiftAStop"},
	},
	effectAPI + "Lift": {
		can:    "ask for a lift",
		limit:  "a lift waits for the passkey of a person of the tenant, whatever the gateway's setting",
		proofs: []string{"TestPostgresIssuerCannotOutrunOrLiftAStop", "TestPostgresTheIssuerStartsNothingAgainWithoutTheOwnersKey", "TestPostgresTheIssuerEnrolsNoKeyThatStartsAgain"},
	},
	effectAPI + "EndEpisode": {
		can:    "end any worker's session in any tenant, so its agent starts nothing more until the Control Plane opens another",
		limit:  "no session opened again, and nothing allowed that was not allowed before",
		proofs: []string{"TestPostgresTheControlPlaneEndsASessionOverTheWire"},
	},
	effectAPI + "FenceRecovery": {
		can: "hold an organization version's work, and avoid a hold: the version is the token's episode claim, which it mints. " +
			"A recovery fence orders an honest Control Plane; it is not a stop",
		limit:  "a fence releases no amount and sends nothing",
		proofs: []string{"TestPostgresIssuerReleasesNothingThatMayHaveHappened", "TestPostgresRecoveryWireRequiresExactCurrentOperatorAuthority"},
	},
	effectAPI + "BindRecoveryCheckpoint": {
		can:    "record a false checkpoint digest for a recovery",
		limit:  "it moves no attempt and no amount",
		proofs: []string{"TestPostgresRecoveryWireRequiresExactCurrentOperatorAuthority"},
	},
	effectAPI + "GetRecoveryFence":     {can: readsEverything},
	effectAPI + "ListRecoveryAttempts": {can: readsEverything},

	// The authority administration API.
	adminAPI + "EnsurePrincipals": {
		can: "open a tenant that does not exist yet, with its own passkey as the owner's, which then uses the operator's model and sandbox keys without a limit of this gateway, " +
			"found one with another key than the owner's, which locks that owner out, and register agents and services, which hold no authority",
		limit: "no human, no passkey and no disabled principal comes back in a tenant that exists, " +
			"and a tenant of its own reaches nothing of another",
		proofs: []string{"TestPostgresIssuerAddsNoHumanPasskeyOrPrincipalBack", "TestPostgresIssuerCannotEscapeIntoAnotherTenant",
			"TestPostgresGenesisEnrolsTheOwnersPasskeyOnTheWire"},
	},
	adminAPI + "GetProvisioning":            {can: readsEverything},
	adminAPI + "GetProvisionBudget":         {can: readsEverything},
	adminAPI + "GetCurrentWorkReassignment": {can: readsEverything},
	adminAPI + "CreateConnectLink": {
		can: "carry a person's press for a link, choose the moment and the screen that person signs at, and use the link itself: it knows the browser's " +
			"cookie, so one press can connect its own account at the provider that was signed, or one whose owner it talks into agreeing there",
		limit: "no link without the press of an active human of that tenant over that workspace, provider, return address and browser, and one press " +
			"makes one link; the link opens once and in one browser, ends with a stop of the tenant or the person and when that person is disabled, and a GitHub account connects only when its owner comes back signed in; " +
			"an account gives an agent no mandate to use it",
		proofs: []string{"TestPostgresIssuerConnectsNoAccountAlone", "TestPostgresWhoMayConnectAnAccount", "TestPostgresOnePressMakesOneConnectLink",
			"TestPostgresConnectLinkOpensOnceInOneBrowser", "TestPostgresALinkIsSpentForACallbackThatBeganEarlier",
			"TestPostgresGitHubConnectionNeedsTheAccountsOwner", "TestPostgresAConnectLinkEndsWithWhatAllowedIt", "TestPostgresAStoppedTenantConnectsNoAccount"},
	},
	adminAPI + "ListConnections": {can: readsEverything},
	adminAPI + "RevokeConnection": {
		can: "disconnect any account: work that needs it stops, and what was admitted and not sent is cancelled. " +
			"Taking an account away only narrows, as a stop does, so it needs no press",
		limit:  "a connection of another tenant than the token names is not found, and an account comes back only through a new link",
		proofs: []string{"TestPostgresConnectionsStayWithTheirTenant", "TestPostgresIssuerConnectsNoAccountAlone"},
	},
	adminAPI + "ListEffectTypes":      {can: "read the catalog, which is the same for every tenant"},
	"HTTP admin.TeamCounterHandler()": {can: readsEverything},
	"HTTP admin.AgentWalletHandler(*agentWallet)": {
		can: "read which account the gateway pays from for any tenant, which the chain shows anyway, and the wallet contract's public code",
	},

	// The activity trail: observations, never authority.
	trailAPI + "GetCoverage":         {can: readsEverything},
	trailAPI + "ListObservations":    {can: readsEverything},
	trailAPI + "ListOwnerExceptions": {can: readsEverything},
	`HTTP "GET " + custody.CallbackPath`: {
		can:    "bring back a link it started: the key itself is no use here, the route takes no token",
		limit:  "nothing without a link that is open and the browser it was opened in",
		proofs: []string{"TestPostgresConnectLinkOpensOnceInOneBrowser"},
	},
	"HTTP POST /internal/github/activity": {
		can:    "nothing with the issuer key: a delivery is signed with the source's own webhook secret",
		limit:  "an unsigned delivery is refused, and a signed one records an observation, which grants nothing",
		proofs: []string{"TestPostgresSignedPushRejectsInvalidSignatureAndDisabledSource", "TestActivityRuntimeRejectsUnboundSourcesAndUnsignedIngress"},
	},

	// The handlers that serve the three services above.
	"HTTP api.Handler()":                         {can: "reach the effect API, listed by RPC"},
	"HTTP admin.Handler()":                       {can: "reach the administration API, listed by RPC"},
	"HTTP (&server.ActivityServer{…}).Handler()": {can: "reach the activity trail, listed by RPC"},

	// The model gateway, on the main, worker and executor listeners.
	"HTTP /v1/responses":        modelCall,
	"HTTP /v1/chat/completions": modelCall,
	"HTTP /v1/messages":         modelCall,
	"HTTP /v1/models":           {can: "list the routes any principal's mandates allow"},
	"HTTP /v1/":                 {can: "reach the model routes above; any other path is not found"},

	// The worker listener's tools.
	"HTTP /mcp": {
		can:   "call the effect tools as any agent of any tenant: the same Propose, Dispatch and Observe as above",
		limit: "no authority effect is a tool, only an agent's episode token is served, and a waiting call stays waiting",
		proofs: []string{"TestPostgresTheEndpointServesOnlyAgentsOfAnEpisode", "TestPostgresDefaultBranchAndAuthorityToolsFailClosed",
			"TestPostgresAnEscalatedCallIsAStructuredResultAndContinuesAfterApproval"},
	},

	// Public or operational.
	"HTTP keyringPattern": {can: "read the public receipt keys, as anyone can"},
	"HTTP GET /healthz":   {can: "read that the process is up"},
	"HTTP GET /readyz":    {can: "read that the database and the schema are ready"},
}

var modelCall = exposure{
	can: "spend any agent's or service's model budget, with content of its choice",
	limit: "every call is priced by the gateway against the budget the owner approved: " +
		"a call proposed in advance at another price is not used",
	proofs: []string{"TestPostgresIssuerPlantsNoFreeModelCall", "TestPostgresMainListenerAdmitsOnlyMandatedMTLSCallers"},
}

func TestEveryGatewayRouteSaysWhatTheIssuerCanDo(t *testing.T) {
	routes := map[string]string{} // the route, and where it is declared
	protoregistry.GlobalFiles.RangeFilesByPackage("helm.gateway.v1", func(file protoreflect.FileDescriptor) bool {
		for i := range file.Services().Len() {
			service := file.Services().Get(i)
			for j := range service.Methods().Len() {
				routes[string(service.Name())+"/"+string(service.Methods().Get(j).Name())] = file.Path()
			}
		}
		return true
	})
	rpcs := len(routes)
	tests := map[string]bool{}
	files := token.NewFileSet()
	must(t, filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" {
			return err
		}
		parsed, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, "_test.go") {
			for _, d := range parsed.Decls {
				if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && strings.HasPrefix(f.Name.Name, "Test") {
					tests[f.Name.Name] = true
				}
			}
			return nil
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || method.Sel.Name != "Handle" && method.Sel.Name != "HandleFunc" {
				return true
			}
			pattern := types.ExprString(call.Args[0])
			if literal, err := strconv.Unquote(pattern); err == nil {
				pattern = literal
			}
			routes["HTTP "+pattern] = files.Position(call.Pos()).String()
			return true
		})
		return nil
	}))
	// Positive controls: both sources were read.
	if rpcs < 20 || len(routes)-rpcs < 12 || len(tests) < 100 {
		t.Fatalf("read %d RPCs, %d HTTP routes and %d tests: the sources were not found", rpcs, len(routes)-rpcs, len(tests))
	}
	for _, route := range slices.Sorted(maps.Keys(routes)) {
		if _, ok := attackSurface[route]; !ok {
			t.Errorf("%s (%s) has no entry: say in attackSurface what the holder of the issuer key can do with it", route, routes[route])
		}
	}
	for _, route := range slices.Sorted(maps.Keys(attackSurface)) {
		e := attackSurface[route]
		if _, ok := routes[route]; !ok {
			t.Errorf("%s has an entry and no route", route)
		}
		if e.can == "" || (e.limit == "") != (len(e.proofs) == 0) {
			t.Errorf("%s: an entry says what the issuer can do, and every limit names its proofs", route)
		}
		for _, proof := range e.proofs {
			if !tests[proof] {
				t.Errorf("%s names %s, which is not a test of the gateway", route, proof)
			}
		}
	}
}
