package disclosure

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func snapshotSHA(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

const header = "item\trows\tunits\n"

func TestThresholdRelease(t *testing.T) {
	for _, tc := range []struct {
		name      string
		threshold int64
		rows      string
		want      string
	}{
		{"on boundary", 8, "lilac\t2\t8\n", "Threshold reached."},
		{"below boundary", 9, "lilac\t2\t8\n", "Threshold not reached."},
		{"negative values", -4, "iris\t4\t-10\nrose\t1\t6\n", "Threshold reached."},
		{"sum all groups", 8, "iris\t2\t15\nrose\t1\t-8\n", "Threshold not reached."},
		{"above signed 32 bit", 500, "iris\t3000\t2999997000\n", "Threshold reached."},
		{"below signed 32 bit", -500, "iris\t3000\t-2999997000\n", "Threshold not reached."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := Select(CatalogID, TaskID, tc.threshold)
			if err != nil || plan.ComputationID() != ComputationID {
				t.Fatalf("select: %v, %v", plan, err)
			}
			file := header + tc.rows
			got, err := plan.Evaluate(snapshotSHA(file), []byte(file))
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestTwoRunThresholdSentences(t *testing.T) {
	// Both parities on each side are attainable even at the outermost allowed thresholds.
	// Change names, group structure, row counts, totals, and snapshot digests between runs.
	for _, threshold := range []int64{-999998, 0, 999998} {
		plan, err := Select(CatalogID, TaskID, threshold)
		if err != nil {
			t.Fatal(err)
		}
		var observations [4]string
		for i, delta := range []int64{-2, -1, 0, 1} {
			file := header + fmt.Sprintf("private%d\t2\t%d\n", i, threshold+delta)
			if i%2 == 1 {
				file += "ζ\t17\t0\n"
			}
			observations[i], err = plan.Evaluate(snapshotSHA(file), []byte(file))
			if err != nil {
				t.Fatal(err)
			}
		}
		want := [4]string{"Threshold not reached.", "Threshold not reached.", "Threshold reached.", "Threshold reached."}
		if observations != want {
			t.Fatalf("threshold %d: %q", threshold, observations)
		}
	}
}

func TestRefusesUnprovedTasks(t *testing.T) {
	for _, tc := range []struct {
		catalog, task string
		threshold     int64
	}{
		{"", TaskID, 0}, {CatalogID, "", 0}, {CatalogID, "total_units.v1", 8},
		{CatalogID, TaskID, -999999}, {CatalogID, TaskID, 999999},
	} {
		p, err := Select(tc.catalog, tc.task, tc.threshold)
		if err == nil || p.ComputationID() != "" {
			t.Fatalf("selected %+v", tc)
		}
		file := header + "x\t1\t0\n"
		if got, err := p.Evaluate(snapshotSHA(file), []byte(file)); err == nil || got != "" {
			t.Fatalf("invalid plan produced %q", got)
		}
	}
}

func TestLeastRefusesAmbiguityAndInsufficiency(t *testing.T) {
	answer := partition{0, 0, 1, 1}
	belowParity := computation{"odd_when_below", partition{0, 1, 2, 2}}
	aboveParity := computation{"odd_when_above", partition{0, 0, 1, 2}}
	for _, catalog := range [][]computation{
		nil,
		{{"silence", partition{}}, {"parity", partition{0, 1, 0, 1}}},
		{{"first_encoding", answer}, {"second_encoding", partition{3, 3, 2, 2}}},
		{belowParity, aboveParity},
	} {
		if id, err := least(answer, catalog); err == nil || id != "" {
			t.Fatalf("unproved selection: %q", id)
		}
	}
	// Removing the answer itself leaves two sufficient but incomparable alternatives.
	// Reintroducing it selects it independently of catalog order.
	exact := computation{"predicate", answer}
	for _, cc := range [][]computation{{exact, aboveParity, belowParity}, {belowParity, aboveParity, exact}} {
		if id, err := least(answer, cc); err != nil || id != exact.id {
			t.Fatalf("selected %q: %v", id, err)
		}
	}
}

func TestEvaluateRejectsSnapshotMismatch(t *testing.T) {
	p, err := Select(CatalogID, TaskID, 8)
	if err != nil {
		t.Fatal(err)
	}
	file := header + "x\t2\t8\n"
	for _, digest := range []string{"", strings.Repeat("g", 64), strings.ToUpper(snapshotSHA(file)), snapshotSHA(header + "y\t2\t8\n")} {
		if got, err := p.Evaluate(digest, []byte(file)); err == nil || got != "" {
			t.Fatalf("released %q for a different commitment", got)
		}
	}
}

func TestEvaluateRejectsMalformedTotals(t *testing.T) {
	p, err := Select(CatalogID, TaskID, 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, rows := range []string{
		"", "\n", "x\t1\t1", "x\t1\t1\r\n", "x\t1\t+1\n", "x\t1\t01\n", "x\t1\t-0\n",
		"\t1\t1\n", "x\t0\t1\n", "x\t-1\t0\n", "x\t01\t1\n", "x\t1\t1\textra\n",
		"x\t1\t1000000\n", "x\t1\t-1000000\n", "x\t4096\t0\ny\t1\t0\n", "x\t4097\t0\n",
		"x\t9999999999999999999\t1\n", "x\t1\t9223372036854775808\n", "x\t1\t-9223372036854775808\n",
		"z\t1\t1\na\t1\t1\n", "z\t1\t1\nz\t1\t1\n", "x\x00\t1\t1\n", "\xff\t1\t1\n",
		strings.Repeat("é", 65) + "\t1\t1\n", strings.Repeat("X", maxFileBytes),
	} {
		file := header + rows
		if got, err := p.Evaluate(snapshotSHA(file), []byte(file)); err == nil || got != "" {
			t.Fatalf("returned %q for malformed totals", got)
		}
	}
	file := "item\tunits\nrose\t1\n"
	if got, err := p.Evaluate(snapshotSHA(file), []byte(file)); err == nil || got != "" {
		t.Fatalf("returned %q for source TSV", got)
	}
}
