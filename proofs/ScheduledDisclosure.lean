import LeastDisclosure

namespace HelmOSS.LeastDisclosure

/-- The schedule, its public time bins and the provider outcomes are fixed in
    both executions. Private input validity is a premise of this model. -/
inductive Slot where
  | deliver (tick : Nat) (recipient title : String)
  | error (tick : Nat) (publicCode : String)
  | silent (tick : Nat)

inductive View where
  | delivery (tick : Nat) (recipient title body : String)
  | error (tick : Nat) (publicCode : String)
  | silent (tick : Nat)
  deriving DecidableEq

def publicTrace (slots : List Slot) (body : String) : List View :=
  slots.map fun slot => match slot with
    | .deliver tick recipient title => .delivery tick recipient title body
    | .error tick code => .error tick code
    | .silent tick => .silent tick

/-- Equal authorized answers give the same entire ordered receiver trace.
    Equality includes scheduled absence, errors, count and the public time bin. -/
theorem scheduled_two_run (slots : List Slot) (t u v : Int)
    (h : (t ≤ u) ↔ (t ≤ v)) :
    publicTrace slots (release t u) = publicTrace slots (release t v) :=
  congrArg (publicTrace slots) (two_run t u v h)

/-- Allowing the private side to suppress an event breaks the guarantee even
    when both private inputs have the same authorized answer. -/
theorem private_schedule_distinguishes (tick : Nat) (to_ title : String) (t u : Int) :
    publicTrace [.silent tick] (release t u) ≠
    publicTrace [.deliver tick to_ title] (release t u) := by
  simp [publicTrace]

/-- Hold public inputs fixed. The input bit says whether a private work order
    arrived. The output bit says whether the receiver sees a corresponding
    action. Equal public observations exclude acting exactly when requested. -/
theorem private_need_excludes_exact_delivery (visibleAction : Bool → Bool)
    (sameObservation : visibleAction false = visibleAction true) :
    ¬ (visibleAction false = false ∧ visibleAction true = true) := by
  intro ⟨absent, present⟩
  have impossible : false = true := absent.symm.trans (sameObservation.trans present)
  cases impossible

/-- A public demand can arrive at runtime. There is a decision whose visible
    action occurs exactly when that demand occurs. With equal public demand,
    two runs have equal occurrence even if their private needs differ. -/
theorem public_demand_permits_exact_delivery :
    ∃ action : Bool → Bool → Bool,
      (∀ demand privateNeed, action demand privateNeed = demand) ∧
      (∀ p q s t, p = q → action p s = action q t) := by
  refine ⟨fun demand _ => demand, ?_, ?_⟩
  · intro _ _
    rfl
  · intro _ _ _ _ sameDemand
    exact sameDemand

/-- The approved slot admits a draft only for the canonical positive sentence.
    The public envelope includes the logical slot, recipient, head and title.
    Provider-assigned IDs and wall-clock arrival times are outside this view. -/
def conditionalDraftSlot (publicMetadata : α) (threshold total : Int) : List (α × String) :=
  if release threshold total = "Threshold reached." then
    [(publicMetadata, "Threshold reached.")]
  else []

/-- The entire public event list, including silence, factors through exactly
    the one authorized bit. Equal bits give identical metadata and bytes. -/
theorem conditional_draft_slot_exactly_one_bit (publicMetadata : α) (t u v : Int) :
    conditionalDraftSlot publicMetadata t u = conditionalDraftSlot publicMetadata t v ↔
      ((t ≤ u) ↔ (t ≤ v)) := by
  by_cases hu : t ≤ u <;> by_cases hv : t ≤ v <;>
    simp [conditionalDraftSlot, release, sentence, hu, hv]

end HelmOSS.LeastDisclosure
