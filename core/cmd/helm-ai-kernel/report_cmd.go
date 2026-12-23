package main

// quantum_posture: reports describe existing classical Ed25519 receipt
// verification; this command adds no cryptographic control and makes no
// post-quantum assurance claim.

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/store"
)

// ── Report Command ─────────────────────────────────────────────────────────

// reportReceiptLimit bounds the receipts that one report reads.
var reportReceiptLimit = 100000

// reportPeriods are the values of report --period and how far back each reaches.
var reportPeriods = map[string]time.Duration{
	"all":       0,
	"hourly":    time.Hour,
	"daily":     24 * time.Hour,
	"weekly":    7 * 24 * time.Hour,
	"monthly":   30 * 24 * time.Hour,
	"quarterly": 90 * 24 * time.Hour,
}

// runReportCmd implements `helm-ai-kernel report`: it lists the evidence that a
// receipt database holds for a standard, and what was checked about it.
//
// It recomputes the hash links of every chain, and the signatures when the
// caller supplies a key. It draws no conclusion about a requirement.
//
// Exit codes:
//
//	0 = report written, no check failed
//	1 = nothing to report, or a chain or signature check failed
//	2 = usage or runtime error
func runReportCmd(args []string, stdout, stderr io.Writer) int {
	cmd := flag.NewFlagSet("report", flag.ContinueOnError)
	cmd.SetOutput(stderr)

	var (
		dbPath     string
		standard   string
		period     string
		since      string
		until      string
		outputPath string
		format     string
		jsonOutput bool
		keyFile    string
	)

	cmd.StringVar(&dbPath, "db", "", "Path to receipt database (SQLite)")
	cmd.StringVar(&standard, "standard", "general", "Standard to list evidence for: "+strings.Join(reportStandards, ", "))
	cmd.StringVar(&period, "period", "all", "Report period: hourly, daily, weekly, monthly, quarterly, all")
	cmd.StringVar(&since, "since", "", "Start time (RFC3339)")
	cmd.StringVar(&until, "until", "", "End time (RFC3339)")
	cmd.StringVar(&keyFile, "trusted-public-key-file", "", "Caller-owned Ed25519 public key file; without it signatures are not checked")
	cmd.StringVar(&outputPath, "output", "", "Output file path (default: stdout)")
	cmd.StringVar(&format, "format", "text", "Output format: text, json")
	cmd.BoolVar(&jsonOutput, "json", false, "Output as JSON (shorthand for --format json)")

	if err := cmd.Parse(args); err != nil {
		return 2
	}

	if jsonOutput {
		format = "json"
	}
	if format != "text" && format != "json" {
		fmt.Fprintf(stderr, "Error: unsupported report format %q; supported formats: text, json\n", format)
		return 2
	}

	if cmd.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected argument %q\n", cmd.Arg(0))
		return 2
	}
	standard = strings.ToLower(standard)
	if err := validateReportStandard(standard); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	start, end, err := reportWindow(period, since, until)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	var trustedKey ed25519.PublicKey
	if keyFile != "" {
		if trustedKey, err = loadTrustedPublicKeyFile(keyFile); err != nil {
			fmt.Fprintf(stderr, "Error: --trusted-public-key-file: %v\n", err)
			return 2
		}
	}

	// Resolve database path.
	if dbPath == "" {
		dir := os.Getenv("HELM_DATA_DIR")
		if dir == "" {
			dir = "data"
		}
		dbPath = filepath.Join(dir, "helm.db")
	}

	receipts, chains, rows, err := readReportReceipts(context.Background(), dbPath, start, end)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	report := buildComplianceReport(receipts, standard, period, checkReceiptChains(chains, rows, trustedKey))

	if len(receipts) == 0 {
		if format == "json" && outputPath == "" {
			_ = writeSurfaceJSON(stdout, report)
		}
		fmt.Fprintf(stderr, "Error: nothing to report: %s holds no receipts of this period.\nPass --db <path> to read another receipt database.\n", dbPath)
		return 1
	}

	// Output.
	w := io.Writer(stdout)
	if outputPath != "" {
		f, err := os.Create(outputPath)
		if err != nil {
			fmt.Fprintf(stderr, "Error: cannot create output file: %v\n", err)
			return 2
		}
		defer f.Close()
		w = f
	}

	switch format {
	case "json":
		data, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintln(w, string(data))
	case "text":
		writeTextReport(w, report)
	}

	if outputPath != "" {
		fmt.Fprintf(stdout, "%sReport generated%s → %s\n", ColorBold+ColorGreen, ColorReset, outputPath)
	}

	if report.ChainIntegrity.failed() {
		return 1
	}
	return 0
}

// readReportReceipts returns the receipts of the window in causal order and
// every chain in the database. A chain cut to the window would leave the links
// at its edges unchecked.
func readReportReceipts(ctx context.Context, dbPath string, start, end time.Time) (receipts []*contracts.Receipt, chains [][]*contracts.Receipt, rows map[string]store.ReceiptChainRow, err error) {
	// Opening a SQLite file creates it.
	if _, err := os.Stat(dbPath); !strings.HasPrefix(dbPath, "file:") && errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, nil
	}
	db, err := openLiteSQLite(dbPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cannot open database %s: %w", dbPath, err)
	}
	defer db.Close()
	receiptStore, err := store.NewSQLiteReceiptStore(db)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to initialize receipt store: %w", err)
	}
	if count, err := receiptStore.CountReceipts(ctx); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to count receipts: %w", err)
	} else if count > reportReceiptLimit {
		return nil, nil, nil, fmt.Errorf("%s holds %d receipts, and a report reads at most %d", dbPath, count, reportReceiptLimit)
	}
	all, err := receiptStore.List(ctx, reportReceiptLimit)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list receipts: %w", err)
	}
	rows, err = receiptStore.ReceiptChainRows(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to list receipt chains: %w", err)
	}
	for _, r := range all {
		if (start.IsZero() || !r.Timestamp.Before(start)) && (end.IsZero() || !r.Timestamp.After(end)) {
			receipts = append(receipts, r)
		}
	}
	sortReceiptsCausally(receipts)
	return receipts, groupReceiptChains(all, rows), rows, nil
}

// ── Report Model ───────────────────────────────────────────────────────────

// ComplianceReport is the structured output of a compliance report.
type ComplianceReport struct {
	Title            string               `json:"title"`
	Standard         string               `json:"standard"`
	Period           string               `json:"period"`
	GeneratedAt      time.Time            `json:"generated_at"`
	GeneratedBy      string               `json:"generated_by"`
	Summary          ReportSummary        `json:"summary"`
	VerdictBreakdown map[string]int       `json:"verdict_breakdown"`
	GateBreakdown    map[string]int       `json:"gate_breakdown,omitempty"`
	ToolBreakdown    map[string]int       `json:"tool_breakdown,omitempty"`
	ChainIntegrity   ChainIntegrityReport `json:"chain_integrity"`
	Requirements     []RequirementMapping `json:"requirements,omitempty"`
	Notes            []string             `json:"notes"`
	SampleReceipts   []*contracts.Receipt `json:"sample_receipts,omitempty"`
}

// ReportSummary contains the high-level statistics.
type ReportSummary struct {
	TotalActions   int `json:"total_actions"`
	AllowedActions int `json:"allowed_actions"`
	DeniedActions  int `json:"denied_actions"`
	// OtherActions counts receipts that are neither, such as an escalation.
	OtherActions int     `json:"other_actions"`
	DenyRate     float64 `json:"deny_rate"`
	FromLamport  uint64  `json:"from_lamport"`
	ToLamport    uint64  `json:"to_lamport"`
	PeriodStart  string  `json:"period_start"`
	PeriodEnd    string  `json:"period_end"`
}

// ── Report Builder ─────────────────────────────────────────────────────────

func buildComplianceReport(receipts []*contracts.Receipt, standard, period string, chain ChainIntegrityReport) *ComplianceReport {
	report := &ComplianceReport{
		Title:            fmt.Sprintf("HELM Compliance Report — %s", strings.ToUpper(standard)),
		Standard:         standard,
		Period:           period,
		GeneratedAt:      time.Now().UTC(),
		GeneratedBy:      "helm-ai-kernel report " + displayVersion(),
		VerdictBreakdown: make(map[string]int),
		ToolBreakdown:    make(map[string]int),
	}

	allowed, denied, signed := 0, 0, 0
	for _, r := range receipts {
		report.VerdictBreakdown[r.Status]++
		switch reportVerdict(r) {
		case "allowed":
			allowed++
		case "denied":
			denied++
		}
		if r.Signature != "" {
			signed++
		}
		// Track by tool if available in metadata.
		if tool, ok := r.Metadata["tool"].(string); ok {
			report.ToolBreakdown[tool]++
		}
	}

	total := len(receipts)
	denyRate := 0.0
	if total > 0 {
		denyRate = float64(denied) / float64(total)
	}

	var fromLamport, toLamport uint64
	var periodStart, periodEnd string
	if total > 0 {
		fromLamport = receipts[0].LamportClock
		toLamport = receipts[total-1].LamportClock
		byTime := func(a, b *contracts.Receipt) int { return a.Timestamp.Compare(b.Timestamp) }
		periodStart = slices.MinFunc(receipts, byTime).Timestamp.UTC().Format(time.RFC3339)
		periodEnd = slices.MaxFunc(receipts, byTime).Timestamp.UTC().Format(time.RFC3339)
	}

	report.Summary = ReportSummary{
		TotalActions:   total,
		AllowedActions: allowed,
		DeniedActions:  denied,
		OtherActions:   total - allowed - denied,
		DenyRate:       denyRate,
		FromLamport:    fromLamport,
		ToLamport:      toLamport,
		PeriodStart:    periodStart,
		PeriodEnd:      periodEnd,
	}

	report.ChainIntegrity = chain

	// The root is computed from these receipts now. Nothing is compared with it.
	if total > 0 {
		root, _ := buildReceiptMerkle(receipts)
		report.ChainIntegrity.MerkleRoot = root
	}

	var note string
	report.Requirements, note = mapRequirements(standard, report, signed)
	if note != "" {
		report.Notes = append(report.Notes, note)
	}
	report.Notes = append(report.Notes, reportDisclaimer)

	// Sample receipts (up to 5).
	report.SampleReceipts = receipts[:min(5, total)]

	return report
}

// ── Output Formatters ──────────────────────────────────────────────────────

func writeTextReport(w io.Writer, r *ComplianceReport) {
	fmt.Fprintf(w, "\n%s%s%s\n", ColorBold, r.Title, ColorReset)
	fmt.Fprintf(w, "Generated: %s by %s\n\n", r.GeneratedAt.Format(time.RFC3339), r.GeneratedBy)

	fmt.Fprintf(w, "── Summary ─────────────────────────────\n")
	fmt.Fprintf(w, "  Total actions:   %d\n", r.Summary.TotalActions)
	fmt.Fprintf(w, "  Allowed:         %d\n", r.Summary.AllowedActions)
	fmt.Fprintf(w, "  Denied:          %d\n", r.Summary.DeniedActions)
	fmt.Fprintf(w, "  Other:           %d\n", r.Summary.OtherActions)
	fmt.Fprintf(w, "  Deny rate:       %.1f%%\n", r.Summary.DenyRate*100)
	fmt.Fprintf(w, "  Lamport range:   %d → %d\n", r.Summary.FromLamport, r.Summary.ToLamport)
	if r.Summary.PeriodStart != "" {
		fmt.Fprintf(w, "  Period:          %s → %s\n", r.Summary.PeriodStart, r.Summary.PeriodEnd)
	}

	chain := r.ChainIntegrity
	fmt.Fprintf(w, "\n── Chain Integrity ─────────────────────\n")
	for _, reason := range chain.Errors {
		fmt.Fprintf(w, "  %sFAILED%s           %s\n", ColorBold+ColorRed, ColorReset, textSafe(reason))
	}
	switch chain.HashLinks {
	case reportCheckNotApplicable:
		fmt.Fprintf(w, "  Hash links:      none to check, each chain holds one receipt\n")
	case reportCheckNotChecked:
	default:
		fmt.Fprintf(w, "  Hash links:      %s, %s recomputed\n", chain.HashLinks, countOf(chain.LinksChecked, "link"))
	}
	if chain.LinksNotChecked > 0 {
		fmt.Fprintf(w, "  Not checked:     %s of receipts that are stored without every hashed field\n", countOf(chain.LinksNotChecked, "link"))
	}
	if chain.Signatures == reportCheckNotChecked {
		fmt.Fprintf(w, "  Signatures:      not checked; pass --trusted-public-key-file <key.pub>\n")
	} else {
		fmt.Fprintf(w, "  Signatures:      %s, checked under the supplied key\n", chain.Signatures)
	}
	fmt.Fprintf(w, "  Checked:         %s in %s, one chain for each session\n", countOf(chain.ChainLength, "receipt"), countOf(chain.Chains, "chain"))
	if chain.MerkleRoot != "" {
		fmt.Fprintf(w, "  Merkle root:     %s (computed now)\n", chain.MerkleRoot[:32]+"…")
	}

	fmt.Fprintf(w, "\n── Evidence ────────────────────────────\n")
	for _, req := range r.Requirements {
		fmt.Fprintf(w, "  %s — %s\n", req.Requirement, req.Description)
		label := "Evidence:"
		if req.Status == evidenceNone {
			label = "No evidence:"
		}
		fmt.Fprintf(w, "    %s %s\n", label, req.Evidence)
	}
	fmt.Fprintln(w)
	for _, note := range r.Notes {
		fmt.Fprintf(w, "  %s\n", note)
	}
	fmt.Fprintln(w)
}

// reportWindow turns the period flags into a time window. A zero bound is open.
// --since and --until take precedence over --period.
func reportWindow(period, since, until string) (start, end time.Time, err error) {
	reach, ok := reportPeriods[cmp.Or(period, "all")]
	if !ok {
		return start, end, fmt.Errorf("unknown period %q; supported periods: hourly, daily, weekly, monthly, quarterly, all", period)
	}
	if reach > 0 {
		start = time.Now().UTC().Add(-reach)
	}
	if since != "" {
		if start, err = time.Parse(time.RFC3339, since); err != nil {
			return start, end, fmt.Errorf("--since %q is not an RFC3339 time", since)
		}
	}
	if until != "" {
		if end, err = time.Parse(time.RFC3339, until); err != nil {
			return start, end, fmt.Errorf("--until %q is not an RFC3339 time", until)
		}
	}
	return start, end, nil
}

func init() {
	Register(Subcommand{
		Name:    "report",
		Aliases: []string{},
		Usage:   "List the evidence in a receipt chain for a standard (--standard, --period, --format)",
		RunFn:   runReportCmd,
	})
}
