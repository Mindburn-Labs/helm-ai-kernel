package main

// quantum_posture: Environment checks report configured signing and evidence readiness.

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// resolveDataDir returns the canonical setup data directory, honoring HELM_DATA_DIR.
func resolveDataDir() string {
	if d := os.Getenv("HELM_DATA_DIR"); d != "" {
		return d
	}
	if d := defaultSetupDataDir(); d != "" {
		return d
	}
	return "data"
}

// doctorDataDirs returns the folders that hold local kernel state: the data
// directory, and the quickstart folder inside it that quickstart uses.
func doctorDataDirs() []string {
	dataDir := resolveDataDir()
	return []string{dataDir, filepath.Join(dataDir, "quickstart")}
}

// doctorQuickstartSuggestion names the command that creates the local state
// doctor looks for. Quickstart does not read HELM_DATA_DIR, so a data directory
// set there is passed on.
func doctorQuickstartSuggestion() string {
	if dataDir := os.Getenv("HELM_DATA_DIR"); dataDir != "" {
		return "Run: helm-ai-kernel quickstart --data-dir " + shellQuote(dataDir)
	}
	return "Run: helm-ai-kernel quickstart"
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func checkCryptoKeys(verbose bool) CheckResult {
	r := CheckResult{Name: "crypto_keys"}
	dirs := doctorDataDirs()
	for _, dir := range dirs {
		if isFile(filepath.Join(dir, "root.pub")) && !isFile(filepath.Join(dir, "root.key")) {
			r.Status = statusFail
			r.Message = "The key that signed the receipts is missing: " + filepath.Join(dir, "root.key")
			r.Suggestion = "Restore root.key from a backup"
			return r
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".helm"))
	}
	for _, dir := range dirs {
		// Lite mode keeps root.key in the data directory itself. The other .key
		// files there sign nothing.
		keys, _ := filepath.Glob(filepath.Join(dir, "keys", "*.key"))
		if rootKey := filepath.Join(dir, "root.key"); isFile(rootKey) {
			keys = append(keys, rootKey)
		}
		if len(keys) > 0 {
			r.Status = statusPass
			r.Message = "Signing key found"
			r.Detail = "key at " + keys[0]
			if public := rootPublicKeyDetail(filepath.Dir(keys[0])); public != "" {
				r.Detail += " (" + public + ")"
			}
			return r
		}
		// setup writes the workstation key as a .seed file.
		seedPath := workstationSigningSeedPath(dir)
		if err := preflightWorkstationSigningSeed(dir, "", ""); err != nil {
			r.Status = statusFail
			r.Message = "Workstation signing key cannot be used: " + err.Error()
			r.Detail = "key at " + seedPath
			r.Suggestion = "Restore the key from a backup, or pass --signing-seed-file"
			return r
		}
		if isFile(seedPath) {
			r.Status = statusPass
			r.Message = "Workstation signing key found"
			r.Detail = "key at " + seedPath
			return r
		}
	}
	r.Status = statusWarn
	r.Message = "No signing key yet"
	r.Suggestion = doctorOnboardingSuggestion
	return r
}

func rootPublicKeyDetail(dir string) string {
	pubPath := filepath.Join(dir, "root.pub")
	data, err := os.ReadFile(pubPath)
	if err != nil {
		return ""
	}
	pub := strings.TrimSpace(string(data))
	if pub == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pub))
	return fmt.Sprintf("public_key_hash: sha256:%x", sum[:6])
}

func checkDataDirectory(verbose bool) CheckResult {
	r := CheckResult{Name: "data_directory"}
	dataDir := resolveDataDir()

	info, err := os.Stat(dataDir)
	if err != nil {
		r.Detail = dataDir
		switch {
		case !os.IsNotExist(err):
			r.Status = statusFail
			r.Message = fmt.Sprintf("Data directory cannot be read: %v", err)
		case os.Getenv("HELM_DATA_DIR") != "":
			r.Status = statusFail
			r.Message = fmt.Sprintf("HELM_DATA_DIR is set to %s, which does not exist", dataDir)
			r.Suggestion = "Create that directory or unset HELM_DATA_DIR"
		default:
			r.Status = statusWarn
			r.Message = fmt.Sprintf("No data directory yet at %s", dataDir)
			r.Suggestion = doctorOnboardingSuggestion
		}
		return r
	}
	if !info.IsDir() {
		r.Status = statusFail
		r.Message = "Data path exists but is not a directory"
		r.Detail = dataDir
		return r
	}

	// Check writability by attempting to create and remove a temp file.
	testPath := filepath.Join(dataDir, ".helm_doctor_probe")
	if err := os.WriteFile(testPath, []byte("probe"), 0600); err != nil {
		r.Status = statusFail
		r.Message = "Data directory not writable"
		r.Detail = fmt.Sprintf("%s: %v", dataDir, err)
		return r
	}
	_ = os.Remove(testPath)

	r.Status = statusPass
	r.Message = fmt.Sprintf("Writable at %s", dataDir)
	r.Detail = dataDir
	return r
}

func checkConfig(verbose bool) CheckResult {
	r := CheckResult{Name: "configuration"}

	// Check HELM_CONFIG_PATH first, then local helm.yaml.
	configPath := os.Getenv("HELM_CONFIG_PATH")
	if configPath != "" {
		if _, err := os.Stat(configPath); err == nil {
			r.Status = statusPass
			r.Message = fmt.Sprintf("Found %s (HELM_CONFIG_PATH)", configPath)
			r.Detail = configPath
			return r
		}
		r.Status = statusWarn
		r.Message = fmt.Sprintf("HELM_CONFIG_PATH set but file not found: %s", configPath)
		r.Suggestion = "Create the config file or unset HELM_CONFIG_PATH to use defaults"
		return r
	}

	var candidates []string
	for _, dataDir := range doctorDataDirs() {
		candidates = append(candidates, filepath.Join(dataDir, "quickstart", "oss_local_first_run.toml"))
	}
	for _, candidate := range append(candidates, "helm.yaml", "helm.yml", ".helm.yaml") {
		if _, err := os.Stat(candidate); err == nil {
			r.Status = statusPass
			r.Message = fmt.Sprintf("Found %s", candidate)
			r.Detail = candidate
			return r
		}
	}

	r.Status = statusWarn
	r.Message = "No config file found, using defaults"
	r.Suggestion = doctorQuickstartSuggestion()
	return r
}

func checkDatabase(verbose bool) CheckResult {
	r := CheckResult{Name: "database"}

	// Check for SQLite database (lite mode).
	for _, dataDir := range doctorDataDirs() {
		dbPath := filepath.Join(dataDir, "helm.db")
		if info, err := os.Stat(dbPath); err == nil && !info.IsDir() {
			r.Status = statusPass
			r.Message = fmt.Sprintf("SQLite file found at %s (%s)", dbPath, formatBytes(info.Size()))
			r.Detail = dbPath
			return r
		}
	}

	// Check if DATABASE_URL is set (Postgres mode).
	if os.Getenv("DATABASE_URL") != "" {
		r.Status = statusPass
		r.Message = "DATABASE_URL configured (PostgreSQL mode)"
		r.Detail = "Connection string set via environment"
		return r
	}

	r.Status = statusWarn
	r.Message = "No receipt database yet; the kernel creates it when it first starts"
	r.Suggestion = doctorQuickstartSuggestion()
	return r
}

func checkPolicyBundles(verbose bool) CheckResult {
	r := CheckResult{Name: "policy_bundles"}

	var policiesDirs []string
	for _, dataDir := range doctorDataDirs() {
		policiesDirs = append(policiesDirs,
			filepath.Join(dataDir, "policies"),
			filepath.Join(dataDir, "quickstart"),
			filepath.Join(dataDir, "quickstart", "reference_packs"),
		)
	}
	policiesDirs = append(policiesDirs, "packs", "policies")

	var total int
	var foundDir string
	for _, dir := range policiesDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			if strings.HasSuffix(name, ".yaml") ||
				strings.HasSuffix(name, ".yml") ||
				strings.HasSuffix(name, ".toml") ||
				strings.HasSuffix(name, ".json") ||
				strings.HasSuffix(name, ".wasm") ||
				strings.HasSuffix(name, ".cel") ||
				strings.HasSuffix(name, ".rego") {
				total++
				if foundDir == "" {
					foundDir = dir
				}
			}
		}
	}

	if total > 0 {
		r.Status = statusPass
		r.Message = fmt.Sprintf("%d policy file(s) found", total)
		r.Detail = fmt.Sprintf("from %s", foundDir)
		return r
	}

	r.Status = statusWarn
	r.Message = "No policy bundles found -- all actions will use default policy"
	r.Suggestion = doctorQuickstartSuggestion()
	return r
}

func checkEvidenceStore(verbose bool) CheckResult {
	r := CheckResult{Name: "evidence_store"}
	dataDir := resolveDataDir()

	var evidenceDirs []string
	for _, dir := range doctorDataDirs() {
		evidenceDirs = append(evidenceDirs, filepath.Join(dir, "evidence"), filepath.Join(dir, "artifacts"))
	}

	for _, dir := range append(evidenceDirs, "evidence") {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			r.Status = statusPass
			r.Message = fmt.Sprintf("Found %s", dir)
			r.Detail = dir
			return r
		}
	}

	r.Status = statusWarn
	r.Message = "No evidence directory yet"
	r.Detail = filepath.Join(dataDir, "evidence")
	r.Suggestion = doctorQuickstartSuggestion()
	return r
}

func checkPortAvailability(verbose bool) CheckResult {
	r := CheckResult{Name: "port_8080"}

	port := 8080
	if envPort := os.Getenv("HELM_PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil {
			port = p
			r.Name = fmt.Sprintf("port_%d", port)
		}
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		r.Status = statusWarn
		r.Message = fmt.Sprintf("Port %d in use (another HELM instance?)", port)
		r.Detail = err.Error()
		return r
	}
	_ = ln.Close()

	r.Status = statusPass
	r.Message = fmt.Sprintf("Port %d available", port)
	return r
}

func checkGoVersion(verbose bool) CheckResult {
	return CheckResult{
		Name:    "go_version",
		Status:  statusInfo,
		Message: runtime.Version(),
		Detail:  fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
	}
}

func checkHELMVersion(verbose bool) CheckResult {
	return CheckResult{
		Name:    "helm_version",
		Status:  statusInfo,
		Message: displayVersion(),
		Detail:  fmt.Sprintf("commit %s, built %s", displayCommit(), displayBuildTime()),
	}
}

func checkDiskSpace(verbose bool) CheckResult {
	r := CheckResult{Name: "disk_space"}
	dataDir := resolveDataDir()

	// Resolve to an absolute path for the statfs call. If data dir does not
	// exist yet, fall back to the current working directory.
	target := dataDir
	if _, err := os.Stat(target); err != nil {
		target = "."
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		absTarget = target
	}

	available, err := availableDiskBytes(absTarget)
	if err != nil {
		r.Status = statusWarn
		r.Message = "Unable to determine disk space"
		r.Detail = err.Error()
		return r
	}

	const oneGB = uint64(1 << 30)

	availableStr := formatBytesUint64(available)
	if available < oneGB {
		r.Status = statusWarn
		r.Message = fmt.Sprintf("Low disk space: %s available", availableStr)
		r.Suggestion = "Free disk space in the data directory partition"
		return r
	}

	r.Status = statusPass
	r.Message = fmt.Sprintf("%s available", availableStr)
	r.Detail = absTarget
	return r
}

func checkSetupLifecycle(verbose bool) CheckResult {
	r := CheckResult{Name: "setup_lifecycle"}
	opts := setupOptions{Scope: "user", Operation: "status", NoQuickstart: true, DataDir: resolveDataDir(), dataDirDefault: true}
	if workspace, err := os.Getwd(); err == nil {
		opts.Workspace = workspace
	}
	var degraded []string
	var repairPreviews []string
	var configured []string
	for _, target := range supportMatrix().DirectSetup {
		for _, scope := range setupInspectionScopes(target) {
			inspect := opts
			inspect.Scope = scope
			inspect.Target = target
			summary, err := inspectSetupTarget(inspect, target)
			if err != nil {
				continue
			}
			label := target + " (" + scope + ")"
			switch summary.Lifecycle {
			case "degraded", "repairable":
				degraded = append(degraded, label)
				inspect.Workspace = summary.Workspace
				inspect.DataDir = summary.DataDir
				if summary.ForeignHookBlocks || summary.HooksDisabledIn != "" {
					repairPreviews = append(repairPreviews, summary.Warnings...)
					continue
				}
				repairPreviews = append(repairPreviews, "Run: "+setupRepairCommand(inspect, "--dry-run"))
			case "configured", "pending", "active":
				configured = append(configured, label)
			}
		}
	}
	if len(degraded) > 0 {
		r.Status = statusFail
		r.Message = "HELM client integration needs repair: " + strings.Join(degraded, ", ")
		r.Suggestion = strings.Join(repairPreviews, "\n")
		return r
	}
	if len(configured) > 0 {
		r.Status = statusPass
		r.Message = "HELM client integration present: " + strings.Join(configured, ", ")
		if verbose {
			r.Detail = "loaded vs trust vs config path is reported by setup status; this check does not claim OrganizationRuntime"
		}
		return r
	}
	r.Status = statusWarn
	r.Message = "No HELM client integration detected"
	r.Suggestion = doctorOnboardingSuggestion
	return r
}

func checkMCPConfigs(verbose bool) CheckResult {
	r := CheckResult{Name: "mcp_configs"}
	var found []string
	for _, path := range defaultMCPConfigPaths() {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			found = append(found, path)
		}
	}
	if len(found) == 0 {
		r.Status = statusInfo
		r.Message = "No local MCP client configs found"
		r.Suggestion = doctorMCPScanSuggestion
		if verbose {
			r.Detail = "mcp scan inspects configs or --manifest/--path; it does not authorize"
		}
		return r
	}
	r.Status = statusInfo
	r.Message = fmt.Sprintf("%d local MCP config(s) present", len(found))
	r.Detail = strings.Join(found, ", ")
	r.Suggestion = doctorMCPScanSuggestion
	return r
}

func formatBytes(b int64) string {
	return formatBytesUint64(uint64(b))
}

func formatBytesUint64(b uint64) string {
	const (
		kb = 1024
		mb = kb * 1024
		gb = mb * 1024
		tb = gb * 1024
	)
	switch {
	case b >= tb:
		return fmt.Sprintf("%.1f TB", float64(b)/float64(tb))
	case b >= gb:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
