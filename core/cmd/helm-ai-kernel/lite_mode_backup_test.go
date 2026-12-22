package main

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestLiteReceiptStoreCanBeReadAfterItsLastWriterCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helm.db")
	db, _, _, err := setupLiteModeWithDBPath(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Force the pool to close the original writer, then open and retire a replacement.
	db.SetMaxIdleConns(0)
	var count int
	if err := db.QueryRow("SELECT count(*) FROM receipts").Scan(&count); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err != nil {
			t.Fatalf("read-only recovery needs %s after the writer closes: %v", suffix, err)
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(path+suffix, 0444); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Error(err)
		}
	})
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	reader, err := sql.Open("sqlite", uri.String())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var restored int
	if err := reader.QueryRow("SELECT count(*) FROM receipts").Scan(&restored); err != nil || restored != count {
		t.Fatalf("read-only receipt count = %d, want %d, error %v", restored, count, err)
	}
}

func TestLiteInMemoryReceiptStore(t *testing.T) {
	for _, path := range []string{":memory:", "file:receipt-test?mode=memory&cache=shared"} {
		t.Run(path, func(t *testing.T) {
			db, _, _, err := setupLiteModeWithDBPath(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var count int
			if err := db.QueryRow("SELECT count(*) FROM receipts").Scan(&count); err != nil {
				t.Fatal(err)
			}
		})
	}
}
