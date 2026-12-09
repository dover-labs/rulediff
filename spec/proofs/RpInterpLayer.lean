/- SPDX-License-Identifier: Apache-2.0 -/

namespace RpInterpLayer

structure GateThresholds where
  tierA   : Nat
  tierB   : Nat
  minConf : Nat
  deriving DecidableEq, Repr

def GateThresholds.wellFormed (t : GateThresholds) : Prop :=
  t.tierB ≤ t.tierA ∧ t.tierA ≤ 255 ∧ t.minConf ≤ 255

def GateThresholds.respectsFloor (t floor : GateThresholds) : Prop :=
  floor.tierA ≤ t.tierA ∧
  floor.tierB ≤ t.tierB ∧
  floor.minConf ≤ t.minConf ∧
  t.wellFormed

def checkRespectsFloor (t floor : GateThresholds) : Bool :=
  decide (floor.tierA ≤ t.tierA) &&
  decide (floor.tierB ≤ t.tierB) &&
  decide (floor.minConf ≤ t.minConf) &&
  decide (t.tierB ≤ t.tierA) &&
  decide (t.tierA ≤ 255) &&
  decide (t.minConf ≤ 255)

structure InterpDiff where
  network    : Nat
  seq        : Nat
  prevHash   : Nat
  diffHash   : Nat
  thresholds : GateThresholds
  expiresAt  : Nat
  sigValid   : Bool
  deriving DecidableEq, Repr

structure InterpState where
  network   : Nat
  baseFloor : GateThresholds
  seq       : Nat
  headHash  : Nat
  active    : GateThresholds
  expiresAt : Option Nat
  deriving DecidableEq, Repr

def InterpState.valid (s : InterpState) : Prop :=
  s.baseFloor.wellFormed ∧ s.active.respectsFloor s.baseFloor

def applyDiff (s : InterpState) (d : InterpDiff) : Option InterpState :=
  if d.sigValid &&
     decide (d.network = s.network) &&
     decide (d.seq = s.seq + 1) &&
     decide (d.prevHash = s.headHash) &&
     checkRespectsFloor d.thresholds s.baseFloor
  then
    some {
      network   := s.network
      baseFloor := s.baseFloor
      seq       := d.seq
      headHash  := d.diffHash
      active    := d.thresholds
      expiresAt := some d.expiresAt
    }
  else
    none

def applyChain (s : InterpState) : List InterpDiff → Option InterpState
  | []      => some s
  | d :: ds =>
      match applyDiff s d with
      | none    => none
      | some s' => applyChain s' ds

def resolveEffective (s : InterpState) (nowEpoch : Nat) : GateThresholds :=
  match s.expiresAt with
  | some exp => if nowEpoch ≤ exp then s.active else s.baseFloor
  | none     => s.baseFloor

theorem checkRespectsFloor_sound (t floor : GateThresholds)
    (h : checkRespectsFloor t floor = true) :
    t.respectsFloor floor := by
  unfold checkRespectsFloor at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := h
  exact ⟨h1, h2, h3, h4, h5, h6⟩

theorem applyDiff_preserves_invariants
    (s s' : InterpState) (d : InterpDiff)
    (hs : s.valid) (hstep : applyDiff s d = some s') :
    s'.valid ∧ s'.baseFloor = s.baseFloor ∧ s'.network = s.network ∧ s'.seq = s.seq + 1 := by
  unfold applyDiff at hstep
  split at hstep
  · rename_i hcond
    injection hstep with hs'
    subst hs'
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
    obtain ⟨⟨⟨⟨_, _⟩, hseq⟩, _⟩, hfloor⟩ := hcond
    have hresp := checkRespectsFloor_sound d.thresholds s.baseFloor hfloor
    exact ⟨⟨hs.1, hresp⟩, rfl, rfl, hseq⟩
  · contradiction

theorem applyChain_preserves_invariants
    (ds : List InterpDiff) (s s' : InterpState)
    (hs : s.valid) (hchain : applyChain s ds = some s') :
    s'.valid ∧ s'.baseFloor = s.baseFloor ∧ s'.network = s.network := by
  induction ds generalizing s with
  | nil =>
      simp only [applyChain, Option.some.injEq] at hchain
      subst hchain
      exact ⟨hs, rfl, rfl⟩
  | cons d rest ih =>
      simp only [applyChain] at hchain
      cases hstep : applyDiff s d with
      | none =>
          rw [hstep] at hchain
          contradiction
      | some smid =>
          rw [hstep] at hchain
          have ⟨hmidValid, hmidBase, hmidNet, _⟩ := applyDiff_preserves_invariants s smid d hs hstep
          have ⟨hfinValid, hfinBase, hfinNet⟩ := ih smid hmidValid hchain
          exact ⟨hfinValid, hfinBase.trans hmidBase, hfinNet.trans hmidNet⟩

theorem applyDiff_rejects_network_mismatch
    (s : InterpState) (d : InterpDiff)
    (hne : d.network ≠ s.network) :
    applyDiff s d = none := by
  unfold applyDiff
  have hfalse : decide (d.network = s.network) = false := by
    simp only [decide_eq_false_iff_not]
    exact hne
  simp [hfalse]

theorem applyDiff_rejects_weakening_tierA
    (s : InterpState) (d : InterpDiff)
    (hweak : d.thresholds.tierA < s.baseFloor.tierA) :
    applyDiff s d = none := by
  unfold applyDiff checkRespectsFloor
  have hfalse : decide (s.baseFloor.tierA ≤ d.thresholds.tierA) = false := by
    simp only [decide_eq_false_iff_not]
    omega
  simp [hfalse]

theorem applyDiff_rejects_replay
    (s : InterpState) (d : InterpDiff)
    (hne : d.seq ≠ s.seq + 1) :
    applyDiff s d = none := by
  unfold applyDiff
  have hfalse : decide (d.seq = s.seq + 1) = false := by
    simp only [decide_eq_false_iff_not]
    exact hne
  simp [hfalse]

theorem resolveEffective_expired_falls_back_to_base
    (s : InterpState) (exp nowEpoch : Nat)
    (hexp : s.expiresAt = some exp) (hlater : exp < nowEpoch) :
    resolveEffective s nowEpoch = s.baseFloor := by
  unfold resolveEffective
  rw [hexp]
  have hnot : ¬(nowEpoch ≤ exp) := by omega
  simp [hnot]

theorem resolveEffective_always_respects_floor
    (s : InterpState) (nowEpoch : Nat) (hs : s.valid) :
    (resolveEffective s nowEpoch).respectsFloor s.baseFloor := by
  unfold resolveEffective
  cases s.expiresAt with
  | none =>
      exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, hs.1⟩
  | some exp =>
      by_cases h : nowEpoch ≤ exp
      · simp only [h, ↓reduceIte]
        exact hs.2
      · simp only [h, ↓reduceIte]
        exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, hs.1⟩

end RpInterpLayer
