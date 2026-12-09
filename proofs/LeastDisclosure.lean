/- `x` records whether the signed total reaches the public threshold, and
   `y` records its parity. Item names, group structure and row counts may vary
   arbitrarily when these two coordinates are fixed. The Go evaluator reads
   canonical, hash-bound TSV and renders only `sentence x`. -/
namespace HelmOSS.LeastDisclosure

inductive Computation
  | silence | parity | threshold | thresholdAndParity
  deriving DecidableEq

def observe : Computation → Bool → Bool → Nat
  | .silence, _, _ => 0
  | .parity, _, odd => if odd then 1 else 0
  | .threshold, reached, _ => if reached then 1 else 0
  | .thresholdAndParity, reached, odd =>
    (if reached then 2 else 0) + (if odd then 1 else 0)

/-- `a` factors through `b` on the four public-task states. -/
abbrev FactorsThrough (a b : Computation) :=
  ∀ x y x' y' : Bool, observe b x y = observe b x' y' → observe a x y = observe a x' y'

abbrev Sufficient (c : Computation) := FactorsThrough .threshold c

abbrev Least (c : Computation) :=
  Sufficient c ∧ ∀ d : Computation, Sufficient d → FactorsThrough c d

theorem threshold_least : Least .threshold := by
  constructor
  · intro _ _ _ _ h
    exact h
  · intro _ h
    exact h

theorem unique_least (c : Computation) (h : Least c) : c = .threshold := by
  have sufficient := h.1
  have below := h.2 .threshold threshold_least.1
  cases c <;> first | rfl | exact absurd sufficient (by decide) | exact absurd below (by decide)

/-- A more detailed answer suffices, but it leaks parity within an answer. -/
theorem threshold_and_parity_strict : Sufficient .thresholdAndParity ∧
    ¬ FactorsThrough .thresholdAndParity .threshold := by decide

def sentence (reached : Bool) : String :=
  if reached then "Threshold reached." else "Threshold not reached."

def release (threshold total : Int) := sentence (decide (threshold ≤ total))

/-- Equal authorized answers yield identical public bytes for any signed totals. -/
theorem two_run (t u v : Int) (h : (t ≤ u) ↔ (t ≤ v)) : release t u = release t v := by
  simp [release, h]

/-- Anyone receiving the sentence can recover the answer, for every signed total. -/
theorem recover_answer (t u : Int) : (release t u = "Threshold reached.") ↔ t ≤ u := by
  by_cases h : t ≤ u <;> simp [release, sentence, h]

end HelmOSS.LeastDisclosure
