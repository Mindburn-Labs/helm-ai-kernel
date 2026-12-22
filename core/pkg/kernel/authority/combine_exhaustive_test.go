package authority

import (
	"math/bits"
	"slices"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/prg"
)

// combineExhaustiveMaxLen covers all boolean fan-in lengths 0..16 across all
// five logic operator cases (5 * (2^17 - 1) = 655,355 pairs), closing the
// fan-in > 8 verification gap against an independent counting reference.
const combineExhaustiveMaxLen = 16

// refCount decides from the number of true results c out of n.
//   - AND (and "" and any unknown operator): c == n (n == 0 -> true)
//   - OR:  c > 0                                    (n == 0 -> false)
//   - NOT: c < n                                    (n == 0 -> false)
func refCount(logic prg.LogicOperator, c, n int) bool {
	switch logic {
	case prg.OR:
		return c > 0
	case prg.NOT:
		return c < n
	default:
		return c == n
	}
}

func bitsOf(mask, n int) []bool {
	r := make([]bool, n)
	for i := range n {
		r[i] = mask&(1<<i) != 0
	}
	return r
}

var exhaustiveLogics = []prg.LogicOperator{prg.AND, prg.OR, prg.NOT, "", "XOR"}

func TestCombineExhaustive(t *testing.T) {
	start := time.Now()
	checked, fails := 0, 0
	fail := func(format string, args ...any) {
		fails++
		if fails <= 5 {
			t.Errorf(format, args...)
		}
	}

	for _, logic := range exhaustiveLogics {
		for n := range combineExhaustiveMaxLen + 1 {
			for mask := range 1 << n {
				rs := bitsOf(mask, n)
				c := bits.OnesCount(uint(mask))
				got := combine(logic, rs)
				checked++

				// P1-P3, P4: agreement with the independent counting reference
				// across AND, OR, NOT, empty, unknown operators, and empty lists.
				if want := refCount(logic, c, n); got != want {
					fail("logic=%q results=%v: combine=%v want=%v", logic, rs, got, want)
				}

				// P5: AND is fail-closed monotone. Clearing any single true
				// result never turns false into true, and a true verdict
				// implies every input result is true.
				if logic == prg.AND || logic == "" {
					if got && c != n {
						fail("AND allowed with a false result: %v", rs)
					}
					if !got {
						for i := range n {
							if mask&(1<<i) != 0 {
								if combine(logic, bitsOf(mask&^(1<<i), n)) {
									fail("AND not monotone: %v false but %v true", rs, bitsOf(mask&^(1<<i), n))
								}
							}
						}
						// Appending any result keeps a false AND list false.
						if combine(logic, append(slices.Clone(rs), true)) {
							fail("AND false list became true by appending true: %v", rs)
						}
					}
					// Appending a false result always denies.
					if combine(logic, append(slices.Clone(rs), false)) {
						fail("AND allowed after appending false: %v", rs)
					}
				}

				// Order independence across all operators.
				rev := slices.Clone(rs)
				slices.Reverse(rev)
				if combine(logic, rev) != got {
					fail("logic=%q order dependent: %v", logic, rs)
				}
			}
		}
	}

	if fails > 0 {
		t.Fatalf("%d failures over %d inputs", fails, checked)
	}
	if checked != 655355 {
		t.Fatalf("checked = %d pairs, want 655355", checked)
	}
	t.Logf("checked %d (logic,list) pairs, lengths 0..%d, in %s", checked, combineExhaustiveMaxLen, time.Since(start))
}
