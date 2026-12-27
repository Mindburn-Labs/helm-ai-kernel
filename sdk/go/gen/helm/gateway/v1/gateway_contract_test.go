// Contract tests for the gateway effect API (HELM-751 s1,
// docs/architecture/gateway-effect-api.md). They pin the wire shape WS-B
// builds against: the operations, the state machine, the identity rule, the
// token scopes and the reason codes the proto names. Every checker also runs
// on a planted violation first, so a checker that cannot fail fails the test.
//
// quantum_posture: contract test only; it reads descriptors and the proto
// source, computes SHA-256 approval-digest vectors, and signs or verifies
// nothing.
package gatewayv1

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const protoRel = "protocols/proto/helm/gateway/v1/gateway.proto"
const registryRel = "protocols/json-schemas/reason-codes/reason-codes-v1.json"

func service(t *testing.T) protoreflect.ServiceDescriptor {
	t.Helper()
	svc := File_helm_gateway_v1_gateway_proto.Services().ByName("EffectGatewayService")
	if svc == nil {
		t.Fatal("EffectGatewayService is missing from the compiled descriptor")
	}
	return svc
}

// The six operations of rev 3.4 §4.2 as eight unary RPCs, plus Cancel and
// GetAttemptContent from WS-B's review, and the receipt reads
// GetAttemptReceipts and ExportReceiptChain (helm-tracker#276), and
// EndEpisode.
func TestServiceHasTheSixOperations(t *testing.T) {
	want := []string{"Propose", "Approve", "Reject", "Cancel", "Dispatch", "Observe", "GetAttempt", "GetAttemptContent", "ListAttempts", "Stop", "GetStopOutcome", "Lift", "EndEpisode", "FenceRecovery", "GetRecoveryFence", "BindRecoveryCheckpoint", "ListRecoveryAttempts", "GetAttemptReceipts", "ExportReceiptChain"}
	methods := service(t).Methods()
	var got []string
	for i := 0; i < methods.Len(); i++ {
		m := methods.Get(i)
		name := string(m.Name())
		got = append(got, name)
		if m.IsStreamingClient() || m.IsStreamingServer() {
			t.Errorf("%s streams; every gateway RPC is unary", name)
		}
		if in := string(m.Input().Name()); in != name+"Request" {
			t.Errorf("%s takes %s, want %sRequest", name, in, name)
		}
		if out := string(m.Output().Name()); out != name+"Response" {
			t.Errorf("%s returns %s, want %sResponse", name, out, name)
		}
		level := m.Options().(*descriptorpb.MethodOptions).GetIdempotencyLevel()
		wantLevel := descriptorpb.MethodOptions_IDEMPOTENCY_UNKNOWN
		if name == "GetAttempt" || name == "GetAttemptContent" || name == "ListAttempts" || name == "GetStopOutcome" || name == "GetRecoveryFence" || name == "ListRecoveryAttempts" ||
			name == "GetAttemptReceipts" || name == "ExportReceiptChain" {
			wantLevel = descriptorpb.MethodOptions_NO_SIDE_EFFECTS
		}
		if level != wantLevel {
			t.Errorf("%s idempotency_level = %v, want %v", name, level, wantLevel)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("RPCs = %v, want %v", got, want)
	}

	// The Connect routes WS-B's adapter calls.
	procedures := map[string]string{
		EffectGatewayServiceProposeProcedure:                "Propose",
		EffectGatewayServiceApproveProcedure:                "Approve",
		EffectGatewayServiceRejectProcedure:                 "Reject",
		EffectGatewayServiceCancelProcedure:                 "Cancel",
		EffectGatewayServiceDispatchProcedure:               "Dispatch",
		EffectGatewayServiceObserveProcedure:                "Observe",
		EffectGatewayServiceGetAttemptProcedure:             "GetAttempt",
		EffectGatewayServiceGetAttemptContentProcedure:      "GetAttemptContent",
		EffectGatewayServiceListAttemptsProcedure:           "ListAttempts",
		EffectGatewayServiceStopProcedure:                   "Stop",
		EffectGatewayServiceGetStopOutcomeProcedure:         "GetStopOutcome",
		EffectGatewayServiceLiftProcedure:                   "Lift",
		EffectGatewayServiceFenceRecoveryProcedure:          "FenceRecovery",
		EffectGatewayServiceGetRecoveryFenceProcedure:       "GetRecoveryFence",
		EffectGatewayServiceBindRecoveryCheckpointProcedure: "BindRecoveryCheckpoint",
		EffectGatewayServiceListRecoveryAttemptsProcedure:   "ListRecoveryAttempts",
		EffectGatewayServiceGetAttemptReceiptsProcedure:     "GetAttemptReceipts",
		EffectGatewayServiceExportReceiptChainProcedure:     "ExportReceiptChain",
		EffectGatewayServiceEndEpisodeProcedure:             "EndEpisode",
	}
	if len(procedures) != len(want) {
		t.Errorf("%d procedure constants checked, want %d", len(procedures), len(want))
	}
	for procedure, method := range procedures {
		if want := "/helm.gateway.v1.EffectGatewayService/" + method; procedure != want {
			t.Errorf("procedure %q, want %q", procedure, want)
		}
	}
}

// The package imports only well-known types. go_package uses the
// helm.mindburn.run vanity prefix, which does not resolve as a Go import, so an
// import of another HELM proto package would generate uncompilable Go.
// ErrorDetail travels in Connect error details, not in these messages.
func TestImportsOnlyWellKnownTypes(t *testing.T) {
	imports := File_helm_gateway_v1_gateway_proto.Imports()
	for i := 0; i < imports.Len(); i++ {
		if path := imports.Get(i).Path(); !strings.HasPrefix(path, "google/protobuf/") {
			t.Errorf("gateway.proto imports %s", path)
		}
	}
}

func enumValues(e protoreflect.EnumDescriptor) []string {
	var out []string
	for i := 0; i < e.Values().Len(); i++ {
		v := e.Values().Get(i)
		out = append(out, fmt.Sprintf("%d:%s", v.Number(), v.Name()))
	}
	return out
}

// The §4.3 state machine and the ADR-0003 settlement states, names and
// numbers frozen.
func TestStateMachineEnums(t *testing.T) {
	cases := []struct {
		enum protoreflect.EnumDescriptor
		want []string
	}{
		{EffectAttemptState(0).Descriptor(), []string{
			"0:EFFECT_ATTEMPT_STATE_UNSPECIFIED",
			"1:EFFECT_ATTEMPT_STATE_PROPOSED",
			"2:EFFECT_ATTEMPT_STATE_DENIED",
			"3:EFFECT_ATTEMPT_STATE_ESCALATED",
			"4:EFFECT_ATTEMPT_STATE_APPROVED",
			"5:EFFECT_ATTEMPT_STATE_REJECTED",
			"6:EFFECT_ATTEMPT_STATE_EXPIRED",
			"7:EFFECT_ATTEMPT_STATE_ADMITTED",
			"8:EFFECT_ATTEMPT_STATE_CANCELLED",
			"9:EFFECT_ATTEMPT_STATE_DISPATCHING",
			"10:EFFECT_ATTEMPT_STATE_DISPATCHED",
			"11:EFFECT_ATTEMPT_STATE_UNKNOWN",
			"12:EFFECT_ATTEMPT_STATE_OBSERVED",
			"13:EFFECT_ATTEMPT_STATE_RECONCILED",
			"14:EFFECT_ATTEMPT_STATE_ESCALATED_TO_HUMAN",
			"15:EFFECT_ATTEMPT_STATE_SETTLED",
			"16:EFFECT_ATTEMPT_STATE_COMPENSATED",
		}},
		{EffectOutcome(0).Descriptor(), []string{
			"0:EFFECT_OUTCOME_UNSPECIFIED", "1:EFFECT_OUTCOME_SUCCEEDED", "2:EFFECT_OUTCOME_FAILED",
		}},
		{OutcomeBasis(0).Descriptor(), []string{
			"0:OUTCOME_BASIS_UNSPECIFIED", "1:OUTCOME_BASIS_OBSERVED", "2:OUTCOME_BASIS_RECONCILED",
		}},
		{SettlementState(0).Descriptor(), []string{
			"0:SETTLEMENT_STATE_UNSPECIFIED",
			"1:SETTLEMENT_STATE_HELD",
			"2:SETTLEMENT_STATE_ESTIMATED",
			"3:SETTLEMENT_STATE_UNRESOLVED_FINAL",
			"4:SETTLEMENT_STATE_CONFIRMED",
			"5:SETTLEMENT_STATE_RELEASED",
		}},
		{ExposureKind(0).Descriptor(), []string{
			"0:EXPOSURE_KIND_UNSPECIFIED", "1:EXPOSURE_KIND_HELD", "2:EXPOSURE_KIND_ESTIMATED",
			"3:EXPOSURE_KIND_CONFIRMED", "4:EXPOSURE_KIND_RELEASED",
		}},
		{AuthorityRowKind(0).Descriptor(), []string{
			"0:AUTHORITY_ROW_KIND_UNSPECIFIED", "1:AUTHORITY_ROW_KIND_TENANT", "2:AUTHORITY_ROW_KIND_PRINCIPAL",
			"3:AUTHORITY_ROW_KIND_MANDATE", "4:AUTHORITY_ROW_KIND_EFFECT_TYPE", "5:AUTHORITY_ROW_KIND_LIMIT",
		}},
		{StopScopeKind(0).Descriptor(), []string{
			"0:STOP_SCOPE_KIND_UNSPECIFIED", "1:STOP_SCOPE_KIND_TENANT", "2:STOP_SCOPE_KIND_PRINCIPAL",
			"3:STOP_SCOPE_KIND_MANDATE", "4:STOP_SCOPE_KIND_EFFECT_TYPE",
		}},
	}
	for _, c := range cases {
		if got := enumValues(c.enum); !slices.Equal(got, c.want) {
			t.Errorf("%s = %v, want %v", c.enum.FullName(), got, c.want)
		}
	}
}

// identityFieldRE matches field names that would assert who the caller is or
// which tenant or workspace it acts in. Rule R9 and ADR-0005: those come only
// from the token.
// That includes delegation: the acting workload is the token's act.sub
// (RFC 8693), never an on_behalf_of or actor field in a request.
var identityFieldRE = regexp.MustCompile(`^(tenant|tenant_id|workspace|workspace_id|principal|principal_id|subject|user_id|actor|actor_id|approver_id|.*_principal_id|.*_actor_id|on_behalf_of.*)$`)

// identityFields walks a message and every message it contains.
func identityFields(msg protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) []string {
	if seen[msg.FullName()] {
		return nil
	}
	seen[msg.FullName()] = true
	var out []string
	for i := 0; i < msg.Fields().Len(); i++ {
		f := msg.Fields().Get(i)
		if identityFieldRE.MatchString(string(f.Name())) {
			out = append(out, string(f.FullName()))
		}
		if f.Message() != nil {
			out = append(out, identityFields(f.Message(), seen)...)
		}
	}
	return out
}

func TestNoRequestCarriesCallerIdentity(t *testing.T) {
	// Planted violation: EffectAttempt carries requester_principal_id, which
	// is output only. The checker must see it.
	planted := (&EffectAttempt{}).ProtoReflect().Descriptor()
	if got := identityFields(planted, map[protoreflect.FullName]bool{}); !slices.Contains(got, "helm.gateway.v1.EffectAttempt.requester_principal_id") ||
		!slices.Contains(got, "helm.gateway.v1.EffectAttempt.requester_actor_id") {
		t.Fatalf("checker missed the planted identity field; got %v", got)
	}

	methods := service(t).Methods()
	for i := 0; i < methods.Len(); i++ {
		in := methods.Get(i).Input()
		for _, field := range identityFields(in, map[protoreflect.FullName]bool{}) {
			if reason, ok := identityFilters[field]; ok {
				t.Logf("%s is allowed: %s", field, reason)
				continue
			}
			t.Errorf("%s carries the identity field %s; tenant and principal come only from the token", in.FullName(), field)
		}
	}
}

// identityFilters are request fields the identity rule flags by name but that
// only filter what a list returns: they say whose attempts to list, never who
// the caller is, which comes only from the token.
var identityFilters = map[string]string{
	"helm.gateway.v1.ListAttemptsRequest.requester_principal_id": "a filter on the attempts of another principal",
	"helm.gateway.v1.ExportReceiptChainRequest.workspace_id":     "the caller's statement of the token's own workspace, refused when it names any other",
}

// floatFields lists float and double fields in a message and the messages it
// contains.
func floatFields(msg protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) []string {
	if seen[msg.FullName()] {
		return nil
	}
	seen[msg.FullName()] = true
	var out []string
	for i := 0; i < msg.Fields().Len(); i++ {
		f := msg.Fields().Get(i)
		if f.Kind() == protoreflect.FloatKind || f.Kind() == protoreflect.DoubleKind {
			out = append(out, string(f.FullName()))
		}
		if f.Message() != nil {
			out = append(out, floatFields(f.Message(), seen)...)
		}
	}
	return out
}

// Money and quantities are integers (rev 3.4 §3): no float anywhere.
func TestNoFloatingPointAndIntegerAmounts(t *testing.T) {
	// Planted violation: google.protobuf.Value.number_value is a double.
	if got := floatFields((&structpb.Value{}).ProtoReflect().Descriptor(), map[protoreflect.FullName]bool{}); len(got) == 0 {
		t.Fatal("checker missed the planted double field")
	}

	messages := File_helm_gateway_v1_gateway_proto.Messages()
	for i := 0; i < messages.Len(); i++ {
		msg := messages.Get(i)
		if found := floatFields(msg, map[protoreflect.FullName]bool{}); len(found) > 0 {
			t.Errorf("floating-point fields %v", found)
		}
		for j := 0; j < msg.Fields().Len(); j++ {
			f := msg.Fields().Get(j)
			name := string(f.Name())
			if (name == "amount" || strings.HasSuffix(name, "_micros")) && f.Kind() != protoreflect.Int64Kind {
				t.Errorf("%s is %v, want int64", f.FullName(), f.Kind())
			}
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, protoRel)); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no %s above the test directory; this test needs the repository checkout", protoRel)
		}
		dir = parent
	}
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func registeredCodes(t *testing.T) map[string]bool {
	t.Helper()
	var reg struct {
		Codes []struct {
			Code string `json:"code"`
		} `json:"codes"`
	}
	if err := json.Unmarshal([]byte(readRepoFile(t, registryRel)), &reg); err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{}
	for _, c := range reg.Codes {
		codes[c.Code] = true
	}
	if len(codes) == 0 {
		t.Fatal("the reason-code registry lists no codes")
	}
	return codes
}

var (
	markerRE      = regexp.MustCompile(`\[reason_code(_pending)?: ([A-Z][A-Z0-9_]*)\]`)
	markerStartRE = regexp.MustCompile(`\[reason_code`)
)

// checkReasonCodes returns the violations in src: a malformed or wrapped
// marker, a reason_code marker naming an unregistered code, a
// reason_code_pending marker naming a code that is now registered, and a
// registered code mentioned outside a marker.
func checkReasonCodes(src string, registry map[string]bool) (registered, pending []string, problems []string) {
	matches := markerRE.FindAllStringSubmatch(src, -1)
	if n := len(markerStartRE.FindAllString(src, -1)); n != len(matches) {
		problems = append(problems, fmt.Sprintf("%d reason-code markers, %d well formed: write each as [reason_code: X] or [reason_code_pending: X] on one line", n, len(matches)))
	}
	for _, m := range matches {
		code := m[2]
		if m[1] == "" {
			registered = append(registered, code)
			if !registry[code] {
				problems = append(problems, fmt.Sprintf("[reason_code: %s] is not in reason-codes-v1.json", code))
			}
		} else {
			pending = append(pending, code)
			if registry[code] {
				problems = append(problems, fmt.Sprintf("[reason_code_pending: %s] is registered now; mark it [reason_code: %s]", code, code))
			}
		}
	}
	outside := markerRE.ReplaceAllString(src, "")
	for code := range registry {
		if regexp.MustCompile(`\b` + code + `\b`).MatchString(outside) {
			problems = append(problems, fmt.Sprintf("registered code %s is named outside a marker", code))
		}
	}
	sort.Strings(problems)
	return registered, pending, problems
}

// Every reason code the proto names exists in the one registry, or is marked
// pending and does not exist yet (ADR-0001 §6).
func TestReasonCodesExistInRegistry(t *testing.T) {
	registry := registeredCodes(t)

	planted := "// [reason_code: NOT_A_REGISTERED_CODE] [reason_code_pending: BUDGET_EXCEEDED]\n" +
		"// APPROVAL_REQUIRED [reason_code_pending:\n// WRAPPED]"
	if _, _, problems := checkReasonCodes(planted, registry); len(problems) != 4 {
		t.Fatalf("checker found %d of the 4 planted problems: %v", len(problems), problems)
	}

	registered, pending, problems := checkReasonCodes(readRepoFile(t, protoRel), registry)
	for _, p := range problems {
		t.Error(p)
	}
	if len(registered) == 0 || len(pending) == 0 {
		t.Fatalf("expected both registered and pending markers, got %d and %d", len(registered), len(pending))
	}
	for _, code := range []string{"EMERGENCY_STOP_FENCED", "BUDGET_EXCEEDED", "APPROVAL_REQUIRED", "APPROVAL_TIMEOUT", "SCHEMA_VIOLATION"} {
		if !slices.Contains(registered, code) {
			t.Errorf("the proto no longer names %s", code)
		}
	}
	// ADR-0001 §6's codes to register, plus IDEMPOTENCY_CONFLICT and
	// STEP_UP_REQUIRED, which this contract adds. When one is
	// registered, this test fails until its marker changes.
	for _, code := range []string{
		"PRINCIPAL_INACTIVE", "MANDATE_INACTIVE", "MANDATE_OUTSIDE_VALIDITY", "EFFECT_OUT_OF_SCOPE",
		"PER_CALL_LIMIT", "ARITHMETIC_OVERFLOW", "APPROVER_NOT_DISTINCT", "APPROVAL_REJECTED",
		"INSUFFICIENT_CREDIT", "ROUTE_UNPRICED", "AUTHORITY_CHANGED", "PERMIT_EXPIRED", "IDEMPOTENCY_CONFLICT",
		"STEP_UP_REQUIRED",
	} {
		if !slices.Contains(pending, code) && !slices.Contains(registered, code) {
			t.Errorf("the proto no longer names %s", code)
		}
	}
}

var (
	rpcRE   = regexp.MustCompile(`^\s*rpc (\w+)\(`)
	scopeRE = regexp.MustCompile(`Token scope: ([a-z][a-z.]*[a-z])`)
)

// rpcScopes reads the "Token scope:" line from each RPC's leading comment.
func rpcScopes(src string) (map[string][]string, error) {
	scopes := map[string][]string{}
	var comment []string
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "//"):
			comment = append(comment, trimmed)
		case rpcRE.MatchString(line):
			name := rpcRE.FindStringSubmatch(line)[1]
			if _, dup := scopes[name]; dup {
				return nil, fmt.Errorf("rpc %s declared twice", name)
			}
			scopes[name] = nil
			for _, m := range scopeRE.FindAllStringSubmatch(strings.Join(comment, "\n"), -1) {
				scopes[name] = append(scopes[name], m[1])
			}
			comment = nil
		default:
			comment = nil
		}
	}
	return scopes, nil
}

// Each RPC names exactly the token scopes WS-B proposed and the coordinator
// resolved (docs/architecture/gateway-effect-api.md, "Resolved").
func TestRPCTokenScopes(t *testing.T) {
	want := map[string][]string{
		"Propose":                {"helm.gateway.propose"},
		"Approve":                {"helm.gateway.decide"},
		"Reject":                 {"helm.gateway.decide"},
		"Cancel":                 {"helm.gateway.propose", "helm.gateway.stop"},
		"Dispatch":               {"helm.gateway.execute"},
		"Observe":                {"helm.gateway.execute"},
		"GetAttempt":             {"helm.gateway.read"},
		"GetAttemptContent":      {"helm.gateway.read"},
		"ListAttempts":           {"helm.gateway.read"},
		"Stop":                   {"helm.gateway.stop"},
		"GetStopOutcome":         {"helm.gateway.read"},
		"Lift":                   {"helm.gateway.propose", "helm.gateway.stop"},
		"FenceRecovery":          {"helm.gateway.stop"},
		"GetRecoveryFence":       {"helm.gateway.read"},
		"BindRecoveryCheckpoint": {"helm.gateway.stop"},
		"ListRecoveryAttempts":   {"helm.gateway.read"},
		"GetAttemptReceipts":     {"helm.gateway.read"},
		"ExportReceiptChain":     {"helm.gateway.read"},
		"EndEpisode":             {"helm.gateway.execute"},
	}

	planted := "  // Token scope: helm.gateway.read.\n  // Token scope: helm.gateway.stop.\n  rpc Planted(PlantedRequest) returns (PlantedResponse);\n" +
		"  rpc Bare(BareRequest) returns (BareResponse);\n"
	got, err := rpcScopes(planted)
	if err != nil || len(got["Planted"]) != 2 || len(got["Bare"]) != 0 {
		t.Fatalf("scope parser misread the planted RPCs: %v, %v", got, err)
	}

	got, err = rpcScopes(readRepoFile(t, protoRel))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Errorf("found scopes for %d RPCs, want %d: %v", len(got), len(want), got)
	}
	for rpc, scopes := range want {
		if s := got[rpc]; !slices.Equal(s, scopes) {
			t.Errorf("rpc %s names token scopes %v, want %v", rpc, s, scopes)
		}
	}
}

// episodeFields walks a message and every message it contains for a field that
// names an episode or an organization version: the ids of a worker token's
// helm_episode claim.
func episodeFields(msg protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) []string {
	if seen[msg.FullName()] {
		return nil
	}
	seen[msg.FullName()] = true
	var out []string
	for i := 0; i < msg.Fields().Len(); i++ {
		f := msg.Fields().Get(i)
		if strings.Contains(string(f.Name()), "episode") || strings.Contains(string(f.Name()), "organization_version") {
			out = append(out, string(f.FullName()))
		}
		if f.Message() != nil {
			out = append(out, episodeFields(f.Message(), seen)...)
		}
	}
	return out
}

// An attempt carries the episode it was proposed in (HELM-752 K7, the worker
// listener's helm_episode claim) as EffectAttempt.episode, on the numbers that
// were free, and a list can be filtered by it. The episode is the token's, never
// a request's: no request message but the list filter names one, so a body
// cannot set what an attempt records. EndEpisodeRequest names the one to end:
// its caller is the Control Plane's own workload, whose token has no episode, and
// all it can do with the name is take that episode's authority away.
func TestEpisodeIsOutputOnlyExceptTheListFilterAndTheEnd(t *testing.T) {
	attempt := (&EffectAttempt{}).ProtoReflect().Descriptor()
	episode := attempt.Fields().ByName("episode")
	if episode == nil || episode.Number() != 29 || episode.Message() == nil || episode.Message().FullName() != "helm.gateway.v1.EpisodeRef" {
		t.Fatalf("EffectAttempt.episode = %v, want field 29 of helm.gateway.v1.EpisodeRef", episode)
	}
	ref := episode.Message()
	want := map[protoreflect.Name]protoreflect.FieldNumber{"episode_id": 1, "work_item_id": 2, "organization_version_id": 3}
	if ref.Fields().Len() != len(want) {
		t.Fatalf("EpisodeRef has %d fields, want %d", ref.Fields().Len(), len(want))
	}
	for name, number := range want {
		if f := ref.Fields().ByName(name); f == nil || f.Number() != number || f.Kind() != protoreflect.StringKind {
			t.Errorf("EpisodeRef.%s: got %v, want string field %d", name, f, number)
		}
	}
	filter := (&ListAttemptsRequest{}).ProtoReflect().Descriptor().Fields().ByName("episode_id")
	if filter == nil || filter.Number() != 9 || filter.Kind() != protoreflect.StringKind {
		t.Fatalf("ListAttemptsRequest.episode_id = %v, want string field 9", filter)
	}

	// Planted violation: an attempt has an episode, which the checker must see.
	if got := episodeFields(attempt, map[protoreflect.FullName]bool{}); !slices.Contains(got, "helm.gateway.v1.EffectAttempt.episode") ||
		!slices.Contains(got, "helm.gateway.v1.EpisodeRef.episode_id") {
		t.Fatalf("checker missed the planted episode field; got %v", got)
	}
	methods := service(t).Methods()
	for i := 0; i < methods.Len(); i++ {
		in := methods.Get(i).Input()
		for _, field := range episodeFields(in, map[protoreflect.FullName]bool{}) {
			if field != "helm.gateway.v1.ListAttemptsRequest.episode_id" && field != "helm.gateway.v1.EndEpisodeRequest.episode_id" {
				t.Errorf("%s carries the episode field %s; the episode comes only from the token", in.FullName(), field)
			}
		}
	}
}

// An attempt names its signed decision receipts (helm-tracker#276) as
// EffectAttempt.receipts, field 30, a frozen reference shape a reader stores:
// chain, sequence, chain hash and signing key id. The gateway sets them from
// its ledger; no request message carries a receipt reference.
func TestReceiptRefsAreOutputOnlyAndFrozen(t *testing.T) {
	attempt := (&EffectAttempt{}).ProtoReflect().Descriptor()
	receipts := attempt.Fields().ByName("receipts")
	if receipts == nil || receipts.Number() != 30 || !receipts.IsList() || receipts.Message() == nil ||
		receipts.Message().FullName() != "helm.gateway.v1.ReceiptRef" {
		t.Fatalf("EffectAttempt.receipts = %v, want repeated helm.gateway.v1.ReceiptRef field 30", receipts)
	}
	ref := receipts.Message()
	want := map[protoreflect.Name]struct {
		number protoreflect.FieldNumber
		kind   protoreflect.Kind
	}{
		"chain_id":     {1, protoreflect.StringKind},
		"seq":          {2, protoreflect.Uint64Kind},
		"receipt_hash": {3, protoreflect.StringKind},
		"kid":          {4, protoreflect.StringKind},
	}
	if ref.Fields().Len() != len(want) {
		t.Fatalf("ReceiptRef has %d fields, want %d", ref.Fields().Len(), len(want))
	}
	for name, w := range want {
		if f := ref.Fields().ByName(name); f == nil || f.Number() != w.number || f.Kind() != w.kind || f.IsList() {
			t.Errorf("ReceiptRef.%s: got %v, want %v field %d", name, f, w.kind, w.number)
		}
	}
	var refersToReceipts func(protoreflect.MessageDescriptor, map[protoreflect.FullName]bool) bool
	refersToReceipts = func(msg protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) bool {
		if msg.FullName() == ref.FullName() {
			return true
		}
		if seen[msg.FullName()] {
			return false
		}
		seen[msg.FullName()] = true
		for i := 0; i < msg.Fields().Len(); i++ {
			if m := msg.Fields().Get(i).Message(); m != nil && refersToReceipts(m, seen) {
				return true
			}
		}
		return false
	}
	// Planted: an attempt refers to a receipt, which the walk must see.
	if !refersToReceipts(attempt, map[protoreflect.FullName]bool{}) {
		t.Fatal("the walk missed EffectAttempt.receipts")
	}
	methods := service(t).Methods()
	for i := 0; i < methods.Len(); i++ {
		if in := methods.Get(i).Input(); refersToReceipts(in, map[protoreflect.FullName]bool{}) {
			t.Errorf("%s carries a receipt reference; receipts come only from the gateway's ledger", in.FullName())
		}
	}
}

// The receipt reads return exact bytes (helm-tracker#276): a reader verifies
// what the gateway stored, not a re-encoding of it. Their requests name an
// attempt or a sequence range; ExportReceiptChain's workspace_id is checked
// against the token and nothing else in them names a tenant or a key.
func TestReceiptReadShapesAreFrozen(t *testing.T) {
	type field struct {
		number protoreflect.FieldNumber
		kind   protoreflect.Kind
		list   bool
	}
	for msg, want := range map[protoreflect.MessageDescriptor]map[protoreflect.Name]field{
		(&SignedReceipt{}).ProtoReflect().Descriptor(): {
			"ref": {1, protoreflect.MessageKind, false}, "receipt_id": {2, protoreflect.StringKind, false},
			"format": {3, protoreflect.StringKind, false}, "receipt": {4, protoreflect.BytesKind, false},
			"binding": {5, protoreflect.BytesKind, false},
		},
		(&GetAttemptReceiptsRequest{}).ProtoReflect().Descriptor(): {"attempt_id": {1, protoreflect.StringKind, false}},
		(&GetAttemptReceiptsResponse{}).ProtoReflect().Descriptor(): {
			"attempt_id": {1, protoreflect.StringKind, false}, "receipts": {2, protoreflect.MessageKind, true},
		},
		(&ExportReceiptChainRequest{}).ProtoReflect().Descriptor(): {
			"workspace_id": {1, protoreflect.StringKind, false}, "from_seq": {2, protoreflect.Uint64Kind, false},
			"to_seq": {3, protoreflect.Uint64Kind, false},
		},
		(&ExportReceiptChainResponse{}).ProtoReflect().Descriptor(): {
			"chain_id": {1, protoreflect.StringKind, false}, "head_seq": {2, protoreflect.Uint64Kind, false},
			"receipts": {3, protoreflect.MessageKind, true}, "bundle": {4, protoreflect.StringKind, false},
		},
	} {
		if msg.Fields().Len() != len(want) {
			t.Errorf("%s has %d fields, want %d", msg.FullName(), msg.Fields().Len(), len(want))
		}
		for name, w := range want {
			f := msg.Fields().ByName(name)
			if f == nil || f.Number() != w.number || f.Kind() != w.kind || f.IsList() != w.list {
				t.Errorf("%s.%s = %v, want %v field %d (list %v)", msg.FullName(), name, f, w.kind, w.number, w.list)
			}
		}
	}
	if m := (&SignedReceipt{}).ProtoReflect().Descriptor().Fields().ByName("ref").Message(); m == nil || m.FullName() != "helm.gateway.v1.ReceiptRef" {
		t.Errorf("SignedReceipt.ref = %v, want helm.gateway.v1.ReceiptRef", m)
	}
	for _, msg := range []protoreflect.MessageDescriptor{
		(&GetAttemptReceiptsResponse{}).ProtoReflect().Descriptor(),
	} {
		if m := msg.Fields().ByName("receipts").Message(); m == nil || m.FullName() != "helm.gateway.v1.SignedReceipt" {
			t.Errorf("%s.receipts = %v, want repeated helm.gateway.v1.SignedReceipt", msg.FullName(), m)
		}
	}
	if m := (&ExportReceiptChainResponse{}).ProtoReflect().Descriptor().Fields().ByName("receipts").Message(); m == nil || m.FullName() != "helm.gateway.v1.ReceiptRef" {
		t.Errorf("ExportReceiptChainResponse.receipts = %v, want repeated helm.gateway.v1.ReceiptRef", m)
	}
}

// Field numbers held for fields a later slice shapes (typed result payloads).
// They are not `reserved`, since buf breaking would then reject the field that
// takes the number, so this test keeps them free. The slice that adds such a
// field updates this list. ApproveRequest field 4, the step-up proof, left it
// when the proof was defined.
func TestHeldFieldNumbersStayFree(t *testing.T) {
	held := []struct {
		msg     protoreflect.MessageDescriptor
		numbers []protoreflect.FieldNumber
	}{
		{(&Observation{}).ProtoReflect().Descriptor(), []protoreflect.FieldNumber{11, 12, 13, 14, 15}},
	}
	for _, h := range held {
		for _, n := range h.numbers {
			if f := h.msg.Fields().ByNumber(n); f != nil {
				t.Errorf("%s field %d is held, but %s uses it", h.msg.FullName(), n, f.Name())
			}
		}
	}
	// Planted: ApproveRequest field 1 is taken, and ByNumber must see it.
	if (&ApproveRequest{}).ProtoReflect().Descriptor().Fields().ByNumber(1) == nil {
		t.Fatal("ByNumber missed a field that exists")
	}
}

// approvalDigestV1 is the reference construction of
// PendingApproval.approval_digest, as the design note specifies it.
func approvalDigestV1(attemptID string, targetDigest, argumentDigest []byte, quote []*ResourceAmount, expiresAt *timestamppb.Timestamp) []byte {
	h := sha256.New()
	u64 := func(v uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		h.Write(b[:])
	}
	field := func(b []byte) {
		u64(uint64(len(b)))
		h.Write(b)
	}
	field([]byte("helm.gateway.v1.approval-digest.v1"))
	field([]byte(attemptID))
	field(targetDigest)
	field(argumentDigest)
	sorted := slices.Clone(quote)
	slices.SortFunc(sorted, func(a, b *ResourceAmount) int { return strings.Compare(a.GetUnit(), b.GetUnit()) })
	u64(uint64(len(sorted)))
	for _, q := range sorted {
		field([]byte(q.GetUnit()))
		u64(uint64(q.GetAmount()))
	}
	field([]byte(rfc3339Seconds(expiresAt)))
	return h.Sum(nil)
}

// rfc3339Seconds is a timestamp as the digest encodes it: RFC 3339, UTC,
// whole seconds, "Z" suffix. Any fractional second is dropped.
func rfc3339Seconds(ts *timestamppb.Timestamp) string {
	return time.Unix(ts.GetSeconds(), 0).UTC().Format("2006-01-02T15:04:05Z")
}

// The approval-digest test vectors. testdata/approval_digest.py is a
// separate Python implementation of the design note's construction; the Go
// reference, the Python one and the note must all carry the same values, so
// a client can check its own encoder.
func TestApprovalDigestVector(t *testing.T) {
	const want = "7efd7515c4c739e32f6c61ef3214bff08013771f5fdc02da1dd2b1e3806edf31"
	const attempt = "0192f0c4-7a1e-7c3b-9d2a-5b8e4f1a2c3d"
	target := sha256.Sum256([]byte("github.com/Mindburn-Labs/example/pull/42"))
	args := sha256.Sum256([]byte(`{"merge_method":"squash"}`))
	quote := []*ResourceAmount{{Unit: "count", Amount: 1}, {Unit: "USD", Amount: 2500}}
	expires := timestamppb.New(time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC))
	// The same instant with a fractional second, as a microsecond database
	// column might return it: truncation to seconds keeps the digest.
	subsecond := timestamppb.New(time.Date(2026, 9, 26, 12, 0, 0, 987654000, time.UTC))

	if got := rfc3339Seconds(subsecond); got != "2026-09-26T12:00:00Z" {
		t.Fatalf("expires_at encodes as %q, want 2026-09-26T12:00:00Z", got)
	}
	got := hex.EncodeToString(approvalDigestV1(attempt, target[:], args[:], quote, expires))
	if got != want {
		t.Fatalf("approval digest = %s, want %s", got, want)
	}
	if got := hex.EncodeToString(approvalDigestV1(attempt, target[:], args[:], quote, subsecond)); got != want {
		t.Errorf("sub-second expires_at changed the digest to %s; it must truncate to %s", got, want)
	}
	// Planted: reordering the quote input must not change the digest;
	// changing an amount or the expiry second must.
	reordered := approvalDigestV1(attempt, target[:], args[:], []*ResourceAmount{quote[1], quote[0]}, expires)
	if hex.EncodeToString(reordered) != want {
		t.Error("the digest depends on quote order; entries must be sorted by unit")
	}
	changed := approvalDigestV1(attempt, target[:], args[:], []*ResourceAmount{{Unit: "count", Amount: 1}, {Unit: "USD", Amount: 2501}}, expires)
	if hex.EncodeToString(changed) == want {
		t.Error("the digest ignores the quote amount")
	}
	later := approvalDigestV1(attempt, target[:], args[:], quote, timestamppb.New(time.Date(2026, 9, 26, 12, 0, 1, 0, time.UTC)))
	if hex.EncodeToString(later) == want {
		t.Error("the digest ignores the expiry second")
	}

	// The independent Python implementation. A missing interpreter fails
	// the test: a vector nobody recomputed proves nothing.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required for the cross-implementation check: %v", err)
	}
	out, err := exec.Command(python, filepath.Join("testdata", "approval_digest.py")).Output()
	if err != nil {
		t.Fatalf("testdata/approval_digest.py: %v", err)
	}
	var py struct {
		WholeSeconds       string `json:"whole_seconds"`
		SubsecondTruncated string `json:"subsecond_truncated"`
		ExpiresText        string `json:"expires_text"`
	}
	if err := json.Unmarshal(out, &py); err != nil {
		t.Fatalf("testdata/approval_digest.py output: %v", err)
	}
	if py.WholeSeconds != want || py.SubsecondTruncated != want || py.ExpiresText != rfc3339Seconds(expires) {
		t.Errorf("Python reference disagrees with Go: %+v, want %s and %s", py, want, rfc3339Seconds(expires))
	}

	doc := readRepoFile(t, "docs/architecture/gateway-effect-api.md")
	for _, v := range []string{want, "2026-09-26T12:00:00.987654Z"} {
		if !strings.Contains(doc, v) {
			t.Errorf("docs/architecture/gateway-effect-api.md does not carry %s", v)
		}
	}
}

// Observation's typed results: one oneof, one member per effect type, on the
// stable fixed members (7, 8 and 9) and the declared Artifact result (10).
func TestObservationTypedResults(t *testing.T) {
	md := (&Observation{}).ProtoReflect().Descriptor()
	oneof := md.Oneofs().ByName("result")
	if oneof == nil {
		t.Fatal("Observation has no result oneof")
	}
	want := map[protoreflect.Name]protoreflect.FieldNumber{"github_pull_request": 7, "github_branch": 8, "github_repository": 9, "artifact": 10}
	if oneof.Fields().Len() != len(want) {
		t.Fatalf("result has %d members, want %d", oneof.Fields().Len(), len(want))
	}
	for name, number := range want {
		f := oneof.Fields().ByName(name)
		if f == nil || f.Number() != number {
			t.Errorf("result member %s: got %v, want field %d", name, f, number)
		}
	}
}

// gitBlobSHA1 is git's blob object ID, the value the branch read-back compares.
func gitBlobSHA1(content []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// GitHubBranchResult.files_digest, as its comment and the design note define
// it. The vector is the one in docs/architecture/gateway-effect-api.md; the
// blob IDs are what `git hash-object` prints for the same bytes.
func TestGitHubBranchFilesDigestVector(t *testing.T) {
	type file struct{ path, mode, content string }
	files := []file{
		{"scripts/ok.sh", "100755", "#!/bin/sh\necho ok\n"},
		{"docs/skeleton.md", "100644", "# Skeleton\n"},
	}
	blobs := map[string]string{
		"docs/skeleton.md": "41b86bfc1930f3be282f9d5dcb8b3816deda7b8c",
		"scripts/ok.sh":    "e37f89b3b76e73e0d000552c897006f0b8ba1b76",
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	var enc []byte
	for _, f := range files {
		blob := gitBlobSHA1([]byte(f.content))
		if blob != blobs[f.path] {
			t.Errorf("%s blob = %s, want %s", f.path, blob, blobs[f.path])
		}
		enc = fmt.Appendf(enc, "%s\x00%s\x00%s\n", f.path, f.mode, blob)
	}
	got := sha256.Sum256(enc)
	const want = "c361fc7cce27fa9aa3f9e7ef1b275961a2418fff20e16fa1846e5bc50b43ec54"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("files_digest = %x, want %s", got, want)
	}
	note := readRepoFile(t, "docs/architecture/gateway-effect-api.md")
	for _, v := range []string{want, blobs["docs/skeleton.md"], blobs["scripts/ok.sh"]} {
		if !strings.Contains(note, v) {
			t.Errorf("the design note no longer carries %s", v)
		}
	}
}
