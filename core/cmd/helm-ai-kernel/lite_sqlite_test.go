package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	helmcrypto "github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/crypto"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/store"
)

// Every process that opens the Lite receipt database can be the last one to
// close it: serve, proxy and mcp serve through the emergency-stop fence, and
// the report and rollup commands. Whichever closes last must leave the WAL and
// its index in place, or a backup client on a read-only mount cannot open the
// database.
func TestLiteReceiptSidecarsSurviveEveryOpenerClosingLast(t *testing.T) {
	cases := []struct {
		name string
		// closeLast closes serve's handle and leaves the opener under test as
		// the last connection to the database.
		closeLast func(t *testing.T, dataDir, dbPath string, serve *sql.DB)
	}{
		{
			name: "report",
			closeLast: func(t *testing.T, _, dbPath string, serve *sql.DB) {
				closeLiteDB(t, serve)
				var stdout, stderr bytes.Buffer
				if code := runReportCmd([]string{"--db", dbPath, "--json"}, &stdout, &stderr); code != 0 {
					t.Fatalf("report exit %d: %s", code, stderr.String())
				}
			},
		},
		{
			name: "rollup",
			closeLast: func(t *testing.T, _, dbPath string, serve *sql.DB) {
				closeLiteDB(t, serve)
				var stdout, stderr bytes.Buffer
				if code := runRollupCmd([]string{"--db", dbPath, "--list", "--json"}, &stdout, &stderr); code != 0 {
					t.Fatalf("rollup exit %d: %s", code, stderr.String())
				}
			},
		},
		{
			name: "emergency-stop fence",
			closeLast: func(t *testing.T, dataDir, _ string, serve *sql.DB) {
				enableEmergencyStopFenceForTest(t)
				fence, err := openStandaloneEmergencyStopFence(context.Background(), dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if fence == nil {
					t.Fatal("emergency-stop fence did not open")
				}
				closeLiteDB(t, serve)
				if err := fence.Close(); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "mcp serve receipts",
			closeLast: func(t *testing.T, dataDir, _ string, serve *sql.DB) {
				t.Setenv("DATABASE_URL", "")
				db, _, err := openMCPReceiptStore(context.Background(), dataDir)
				if err != nil {
					t.Fatal(err)
				}
				closeLiteDB(t, serve)
				closeLiteDB(t, db)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			dbPath := filepath.Join(dataDir, "helm.db")
			serve, _, receipts, err := setupLiteModeWithDBPath(context.Background(), dbPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = serve.Close() })
			signer := newLiteBackupSigner(t)
			issued := appendSignedLiteReceipts(t, receipts, signer, "session-last-closer", 3)

			tc.closeLast(t, dataDir, dbPath, serve)

			for _, suffix := range []string{"-wal", "-shm"} {
				if _, err := os.Stat(dbPath + suffix); err != nil {
					t.Fatalf("%s closed last and removed %s: %v", tc.name, suffix, err)
				}
			}
			makeLiteDataReadOnly(t, dbPath)
			reader := openLiteReceiptReader(t, dbPath)
			rows := liteReceiptRows(t, reader)
			if len(rows) != len(issued) {
				t.Fatalf("read-only reader saw %d receipts, want %d", len(rows), len(issued))
			}
			for i, receipt := range issued {
				if rows[i]["receipt_id"] != receipt.ReceiptID {
					t.Fatalf("read-only row %d = %v, want %s", i, rows[i]["receipt_id"], receipt.ReceiptID)
				}
			}
		})
	}
}

// database/sql replaces physical connections (the receipt store retires them
// hourly). Settings applied once to the first connection are lost on the
// replacement, so each one must be applied as the connection opens.
func TestLiteSQLiteConnectionSettingsSurviveConnectionRecycle(t *testing.T) {
	cases := []struct {
		name string
		open func(t *testing.T, dataDir string) *sql.DB
	}{
		{
			name: "serve",
			open: func(t *testing.T, dataDir string) *sql.DB {
				db, _, _, err := setupLiteModeWithDBPath(context.Background(), filepath.Join(dataDir, "helm.db"))
				if err != nil {
					t.Fatal(err)
				}
				return db
			},
		},
		{
			name: "emergency-stop fence",
			open: func(t *testing.T, dataDir string) *sql.DB {
				enableEmergencyStopFenceForTest(t)
				fence, err := openStandaloneEmergencyStopFence(context.Background(), dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if fence == nil {
					t.Fatal("emergency-stop fence did not open")
				}
				return fence.db
			},
		},
		{
			name: "mcp serve receipts",
			open: func(t *testing.T, dataDir string) *sql.DB {
				t.Setenv("DATABASE_URL", "")
				db, _, err := openMCPReceiptStore(context.Background(), dataDir)
				if err != nil {
					t.Fatal(err)
				}
				return db
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := tc.open(t, t.TempDir())
			t.Cleanup(func() { _ = db.Close() })

			assertLiteSQLiteConnectionSettings(t, db, "first connection")
			db.SetConnMaxLifetime(time.Nanosecond)
			assertLiteSQLiteConnectionSettings(t, db, "replacement connection")
			if stats := db.Stats(); stats.MaxLifetimeClosed == 0 {
				t.Fatalf("pool did not retire a connection: %+v", stats)
			}
		})
	}
}

// Receipts written through the store come back byte for byte through the
// path a backup takes: the writers close, the database is read-only, a reader
// opens it with mode=ro and copies it with the SQLite online backup API.
func TestLiteSignedReceiptsRoundTripThroughReadOnlyBackup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "helm.db")
	db, _, receipts, err := setupLiteModeWithDBPath(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	signer := newLiteBackupSigner(t)
	issued := appendSignedLiteReceipts(t, receipts, signer, "session-a", 3)
	issued = append(issued, appendSignedLiteReceipts(t, receipts, signer, "session-b", 2)...)
	written := liteReceiptRows(t, db)
	if len(written) != len(issued) {
		t.Fatalf("writer holds %d receipts, want %d", len(written), len(issued))
	}
	closeLiteDB(t, db)

	makeLiteDataReadOnly(t, dbPath)
	reader := openLiteReceiptReader(t, dbPath)
	conn, err := reader.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, stmt := range []string{"PRAGMA query_only = ON", "BEGIN"} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	direct := liteReceiptRows(t, conn)
	snapshotPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := conn.Raw(func(driverConn any) error {
		source, ok := driverConn.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		if !ok {
			return fmt.Errorf("%T has no online backup", driverConn)
		}
		backup, err := source.NewBackup(snapshotPath)
		if err != nil {
			return err
		}
		if _, err := backup.Step(-1); err != nil {
			_ = backup.Finish()
			return err
		}
		return backup.Finish()
	}); err != nil {
		t.Fatalf("online backup from the read-only reader: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}

	snapshot, err := sql.Open("sqlite", snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	var integrity string
	if err := snapshot.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("snapshot integrity = %q, error %v", integrity, err)
	}
	restored := liteReceiptRows(t, snapshot)

	if !reflect.DeepEqual(direct, written) {
		t.Fatalf("read-only rows differ from the writer's rows\nread-only: %v\nwriter:    %v", direct, written)
	}
	if !reflect.DeepEqual(restored, written) {
		t.Fatalf("backup rows differ from the writer's rows\nbackup: %v\nwriter: %v", restored, written)
	}

	byID := make(map[string]map[string]any, len(restored))
	for _, row := range restored {
		byID[row["receipt_id"].(string)] = row
	}
	previousChainHash := map[string]string{}
	for _, receipt := range issued {
		row, ok := byID[receipt.ReceiptID]
		if !ok {
			t.Fatalf("backup lost receipt %s", receipt.ReceiptID)
		}
		issuedEnvelope, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		envelope, _ := row["receipt_envelope"].(string)
		if envelope != string(issuedEnvelope) {
			t.Fatalf("receipt %s envelope changed\nbackup: %s\nissued: %s", receipt.ReceiptID, envelope, issuedEnvelope)
		}
		var decoded contracts.Receipt
		if err := json.Unmarshal([]byte(envelope), &decoded); err != nil {
			t.Fatal(err)
		}
		if ok, err := signer.VerifyReceipt(&decoded); err != nil || !ok {
			t.Fatalf("receipt %s from the backup does not verify: ok=%v error=%v", receipt.ReceiptID, ok, err)
		}
		chainHash, err := contracts.ReceiptChainHash(&decoded)
		if err != nil {
			t.Fatal(err)
		}
		if row["chain_hash"] != chainHash {
			t.Fatalf("receipt %s chain_hash = %v, want %s", receipt.ReceiptID, row["chain_hash"], chainHash)
		}
		if decoded.PrevHash != previousChainHash[decoded.SessionID] {
			t.Fatalf("receipt %s prev_hash = %q, want %q", receipt.ReceiptID, decoded.PrevHash, previousChainHash[decoded.SessionID])
		}
		previousChainHash[decoded.SessionID] = chainHash
	}
}

func newLiteBackupSigner(t *testing.T) *helmcrypto.Ed25519Signer {
	t.Helper()
	signer, err := helmcrypto.NewEd25519Signer("lite-backup")
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// appendSignedLiteReceipts appends count signed receipt.v5 receipts to one
// causal session and returns them as issued.
func appendSignedLiteReceipts(t *testing.T, receipts store.ReceiptStore, signer helmcrypto.Signer, sessionID string, count int) []*contracts.Receipt {
	t.Helper()
	issued := make([]*contracts.Receipt, 0, count)
	for i := 0; i < count; i++ {
		var receipt *contracts.Receipt
		err := receipts.AppendCausal(context.Background(), sessionID, func(_ *contracts.Receipt, lamport uint64, prevHash string) (*contracts.Receipt, error) {
			receipt = &contracts.Receipt{
				ReceiptID:        fmt.Sprintf("%s-receipt-%d", sessionID, lamport),
				DecisionID:       fmt.Sprintf("%s-decision-%d", sessionID, lamport),
				EffectID:         fmt.Sprintf("%s-effect-%d", sessionID, lamport),
				Status:           "OK",
				OutputHash:       fmt.Sprintf("sha256:output-%s-%d", sessionID, lamport),
				DecisionHash:     fmt.Sprintf("sha256:decision-%s-%d", sessionID, lamport),
				Timestamp:        time.Unix(1700000000+int64(lamport), 123456789).UTC(),
				ExecutorID:       "lite-backup-test",
				Metadata:         map[string]any{"tool": "backup.round_trip", "attempt": float64(lamport)},
				PrevHash:         prevHash,
				LamportClock:     lamport,
				ArgsHash:         fmt.Sprintf("sha256:args-%s-%d", sessionID, lamport),
				SignatureVersion: contracts.ReceiptSignatureV5,
				Verdict:          "ALLOW",
				PolicyHash:       "sha256:policy",
				SessionID:        sessionID,
			}
			return receipt, signer.SignReceipt(receipt)
		})
		if err != nil {
			t.Fatalf("append receipt %d to %s: %v", i+1, sessionID, err)
		}
		issued = append(issued, receipt)
	}
	return issued
}

type liteRowQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// liteReceiptRows returns every receipts row in append order, each column as
// the driver returned it, so rows from two databases compare exactly.
func liteReceiptRows(t *testing.T, db liteRowQueryer) []map[string]any {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), "SELECT * FROM receipts ORDER BY append_sequence")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			t.Fatal(err)
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			row[column] = values[i]
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// makeLiteDataReadOnly leaves the database, its sidecars and their directory
// as a backup client sees them on a read-only mount.
func makeLiteDataReadOnly(t *testing.T, dbPath string) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(dbPath+suffix, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Dir(dbPath)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
}

// openLiteReceiptReader opens the database the way the backup client does:
// read-only, through a plain pool rather than the writers' opener.
func openLiteReceiptReader(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	uri := url.URL{Scheme: "file", Path: dbPath, RawQuery: "mode=ro"}
	reader, err := sql.Open("sqlite", uri.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader
}

func closeLiteDB(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// assertLiteSQLiteConnectionSettings reads every connection-scoped setting the
// Lite receipt database relies on from one physical connection.
func assertLiteSQLiteConnectionSettings(t *testing.T, db *sql.DB, label string) {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var journalMode string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Errorf("%s: journal_mode = %q, want wal", label, journalMode)
	}
	for _, setting := range []struct {
		pragma string
		want   int64
	}{
		{"busy_timeout", 5000},
		{"synchronous", 1}, // NORMAL
		{"temp_store", 2},  // MEMORY
		{"wal_autocheckpoint", 1000},
	} {
		var got int64
		if err := conn.QueryRowContext(ctx, "PRAGMA "+setting.pragma).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != setting.want {
			t.Errorf("%s: %s = %d, want %d", label, setting.pragma, got, setting.want)
		}
	}
	if err := conn.Raw(func(driverConn any) error {
		control, ok := driverConn.(sqlite.FileControl)
		if !ok {
			return fmt.Errorf("%T has no file control", driverConn)
		}
		persist, err := control.FileControlPersistWAL("main", -1)
		if err != nil {
			return err
		}
		if persist != 1 {
			t.Errorf("%s: persist_wal = %d, want 1", label, persist)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
