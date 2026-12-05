import Infracle.Minimal

/-!
# Reachability with a vertex filter, and the compromise closure

A finite graph is a successor function `succ : V → List V` and a list `univ` that holds every
successor. `Reach succ ok s v` says the walk from `s` reaches `v` entering only vertices that pass
the filter `ok`. The start is always reached, whatever the filter says.

`closure succ ok univ s` computes the same set as a fixpoint: start from `{s}`, add every vertex
that passes `ok` and has a predecessor in the set, `univ.length` times (`closure_iff`). It is a
membership function `V → Bool`, not the visiting order of the Rust depth-first search; only the
set matters to its callers.

`Game` is the compromise search of `crates/infracle-core/src/compromise.rs` with the moves left
abstract. A position may own a component (`Position::Owned(c)`). The moves out of a position do
not read which components may be taken over; only entering an owned position does
(`Game.enter`), as in the Rust `closure`. Routes, firewalls and relays live inside `moves`. S3
channels are not in the Rust code yet; by docs/compromise.md they depend only on the position,
so they fit inside `moves` too.
-/

namespace Infracle

namespace Graph

variable {V : Type} [DecidableEq V]

/-- `v` is reached from `s` through vertices that pass `ok`. -/
inductive Reach (succ : V → List V) (ok : V → Bool) (s : V) : V → Prop
  | refl : Reach succ ok s s
  | step {u v : V} : Reach succ ok s u → v ∈ succ u → ok v = true → Reach succ ok s v

omit [DecidableEq V] in
/-- **Monotone in the filter.** Letting more vertices in never loses a reached vertex. -/
theorem Reach.mono {succ : V → List V} {ok ok' : V → Bool} {s v : V}
    (hok : ∀ v, ok v = true → ok' v = true) (h : Reach succ ok s v) : Reach succ ok' s v := by
  induction h with
  | refl => exact .refl
  | step _ hv hokv ih => exact .step ih hv (hok _ hokv)

/-- One round: add every vertex that passes `ok` and has a predecessor in `X`. -/
def grow (succ : V → List V) (ok : V → Bool) (univ : List V) (X : V → Bool) (v : V) : Bool :=
  X v || (ok v && univ.any fun u => X u && decide (v ∈ succ u))

/-- `i` rounds from `{s}`. -/
def iter (succ : V → List V) (ok : V → Bool) (univ : List V) (s : V) : Nat → V → Bool
  | 0 => fun v => decide (v = s)
  | i + 1 => grow succ ok univ (iter succ ok univ s i)

/-- The vertices reached from `s`: `univ.length` rounds. -/
def closure (succ : V → List V) (ok : V → Bool) (univ : List V) (s : V) : V → Bool :=
  iter succ ok univ s univ.length

section

variable {succ : V → List V} {ok : V → Bool} {univ : List V} {s : V}

theorem iter_le_succ {i : Nat} {v : V} (h : iter succ ok univ s i v = true) :
    iter succ ok univ s (i + 1) v = true := by
  show (iter succ ok univ s i v || _) = true
  rw [h, Bool.true_or]

theorem iter_start (i : Nat) : iter succ ok univ s i s = true := by
  induction i with
  | zero => exact decide_eq_true rfl
  | succ i ih => exact iter_le_succ ih

theorem iter_sound {i : Nat} {v : V} (h : iter succ ok univ s i v = true) :
    Reach succ ok s v := by
  induction i generalizing v with
  | zero =>
    have : v = s := of_decide_eq_true h
    subst this
    exact .refl
  | succ i ih =>
    simp only [iter, grow, Bool.or_eq_true, Bool.and_eq_true, List.any_eq_true,
      decide_eq_true_eq] at h
    rcases h with h | ⟨hok, u, _, hu, hv⟩
    · exact ih h
    · exact .step (ih hu) hv hok

/-- Every vertex of a round is the start or in `univ`. -/
theorem iter_mem (hs : s ∈ univ) (hU : ∀ u, ∀ v ∈ succ u, v ∈ univ) {i : Nat} {v : V}
    (h : iter succ ok univ s i v = true) : v ∈ univ := by
  induction i generalizing v with
  | zero =>
    have : v = s := of_decide_eq_true h
    exact this ▸ hs
  | succ i ih =>
    simp only [iter, grow, Bool.or_eq_true, Bool.and_eq_true, List.any_eq_true,
      decide_eq_true_eq] at h
    rcases h with h | ⟨_, u, _, _, hv⟩
    · exact ih h
    · exact hU u v hv

omit [DecidableEq V] in
/-- Counting strictly grows when one set strictly grows on the list. -/
theorem countP_lt {l : List V} {p q : V → Bool} (hpq : ∀ x ∈ l, p x = true → q x = true)
    {y : V} (hy : y ∈ l) (hqy : q y = true) (hpy : p y = false) :
    l.countP p < l.countP q := by
  induction l with
  | nil => exact absurd hy List.not_mem_nil
  | cons a l ih =>
    rw [List.countP_cons, List.countP_cons]
    have hle : l.countP p ≤ l.countP q :=
      List.countP_mono_left fun x hx => hpq x (List.mem_cons_of_mem _ hx)
    rcases List.mem_cons.1 hy with rfl | hy
    · rw [hqy, hpy]
      simp only [Bool.false_eq_true, ↓reduceIte]
      omega
    · have hlt := ih (fun x hx => hpq x (List.mem_cons_of_mem _ hx)) hy
      cases hpa : p a
      · cases q a <;> simp only [Bool.false_eq_true, ↓reduceIte] <;> omega
      · rw [hpq a (List.mem_cons_self ..) hpa]
        simp only [↓reduceIte]
        omega

omit [DecidableEq V] in
/-- Core's `List.all_eq_false` uses `Classical.choice`. -/
theorem exists_of_all_eq_false {l : List V} {p : V → Bool} (h : l.all p = false) :
    ∃ x ∈ l, p x = false := by
  induction l with
  | nil => exact (nomatch h)
  | cons a l ih =>
    cases hpa : p a
    · exact ⟨a, List.mem_cons_self .., hpa⟩
    · rw [List.all_cons, hpa, Bool.true_and] at h
      obtain ⟨x, hx, hpx⟩ := ih h
      exact ⟨x, List.mem_cons_of_mem _ hx, hpx⟩

/-- Round `i` is a fixpoint on `univ`. -/
def Fixed (succ : V → List V) (ok : V → Bool) (univ : List V) (s : V) (i : Nat) : Bool :=
  univ.all fun v => iter succ ok univ s (i + 1) v == iter succ ok univ s i v

theorem iter_eq_of_fixed (hs : s ∈ univ) (hU : ∀ u, ∀ v ∈ succ u, v ∈ univ) {i : Nat}
    (h : Fixed succ ok univ s i = true) (v : V) :
    iter succ ok univ s (i + 1) v = iter succ ok univ s i v := by
  by_cases hv : v ∈ univ
  · exact eq_of_beq (List.all_eq_true.1 h v hv)
  · cases h₁ : iter succ ok univ s (i + 1) v
    · cases h₀ : iter succ ok univ s i v
      · rfl
      · exact absurd (iter_mem hs hU h₀) hv
    · exact absurd (iter_mem hs hU h₁) hv

theorem fixed_succ (hs : s ∈ univ) (hU : ∀ u, ∀ v ∈ succ u, v ∈ univ) {i : Nat}
    (h : Fixed succ ok univ s i = true) : Fixed succ ok univ s (i + 1) = true := by
  have e : iter succ ok univ s (i + 1) = iter succ ok univ s i :=
    funext (iter_eq_of_fixed hs hU h)
  show (univ.all fun v => grow succ ok univ (iter succ ok univ s (i + 1)) v ==
    iter succ ok univ s (i + 1) v) = true
  rw [e]
  exact h

/-- Each round either is a fixpoint or has at least `i + 1` vertices of `univ`. -/
theorem fixed_or_count (hs : s ∈ univ) (hU : ∀ u, ∀ v ∈ succ u, v ∈ univ) (i : Nat) :
    Fixed succ ok univ s i = true ∨ i + 1 ≤ univ.countP (iter succ ok univ s i) := by
  induction i with
  | zero =>
    right
    have : 0 < univ.countP (iter succ ok univ s 0) :=
      List.countP_pos_iff.2 ⟨s, hs, iter_start 0⟩
    omega
  | succ i ih =>
    cases hf : Fixed succ ok univ s i
    · right
      have hc := ih.resolve_left (by rw [hf]; decide)
      obtain ⟨v, hv, hne⟩ := exists_of_all_eq_false hf
      have hlt : univ.countP (iter succ ok univ s i) <
          univ.countP (iter succ ok univ s (i + 1)) := by
        cases h₀ : iter succ ok univ s i v
        · cases h₁ : iter succ ok univ s (i + 1) v
          · rw [h₀, h₁] at hne; exact absurd hne (by decide)
          · exact countP_lt (fun x _ hx => iter_le_succ hx) hv h₁ h₀
        · rw [h₀, iter_le_succ h₀] at hne; exact absurd hne (by decide)
      omega
    · exact Or.inl (fixed_succ hs hU hf)

theorem closure_fixed (hs : s ∈ univ) (hU : ∀ u, ∀ v ∈ succ u, v ∈ univ) :
    Fixed succ ok univ s univ.length = true :=
  (fixed_or_count hs hU univ.length).resolve_right fun h =>
    absurd (Nat.le_trans h List.countP_le_length) (Nat.not_succ_le_self _)

/-- **The fixpoint is the reachable set.** With the start and every successor in `univ`, the
computed closure holds exactly the vertices reached. -/
theorem closure_iff (hs : s ∈ univ) (hU : ∀ u, ∀ v ∈ succ u, v ∈ univ) {v : V} :
    closure succ ok univ s v = true ↔ Reach succ ok s v := by
  constructor
  · exact iter_sound
  · intro h
    induction h with
    | refl => exact iter_start _
    | @step u w _ hw hokw ih =>
      rw [closure, ← iter_eq_of_fixed hs hU (closure_fixed hs hU)]
      show (_ || (ok w && univ.any fun u => _ && decide (w ∈ succ u))) = true
      rw [Bool.or_eq_true, Bool.and_eq_true, List.any_eq_true]
      exact Or.inr ⟨hokw, u, iter_mem hs hU ih, Bool.and_eq_true _ _ ▸ ⟨ih, decide_eq_true hw⟩⟩

end

/-- **The computed closure is monotone in the filter**, with no hypothesis on the graph. -/
theorem closure_mono {succ : V → List V} {ok ok' : V → Bool} {univ : List V} {s v : V}
    (hok : ∀ v, ok v = true → ok' v = true) (h : closure succ ok univ s v = true) :
    closure succ ok' univ s v = true := by
  suffices ∀ i v, iter succ ok univ s i v = true → iter succ ok' univ s i v = true from
    this _ _ h
  intro i
  induction i with
  | zero => exact fun _ h => h
  | succ i ih =>
    intro v h
    simp only [iter, grow, Bool.or_eq_true, Bool.and_eq_true, List.any_eq_true] at h ⊢
    rcases h with h | ⟨hokv, u, hu, hX, hv⟩
    · exact Or.inl (ih v h)
    · exact Or.inr ⟨hok v hokv, u, hu, ih u hX, hv⟩

/-! The path `0 → 1 → 2`: blocking `1` cuts off `2`, and the start is reached anyway. -/

example : closure (fun v : Nat => if v = 0 then [1] else if v = 1 then [2] else [])
    (fun v => v != 1) [0, 1, 2] 0 2 = false := by decide

example : closure (fun v : Nat => if v = 0 then [1] else if v = 1 then [2] else [])
    (fun v => v != 0) [0, 1, 2] 0 2 = true := by decide

end Graph

/-! ## The compromise closure -/

open Graph

/-- The attacker's position graph, with the moves left abstract. `owned p = some c` when `p` is
`Position::Owned(c)`. `univ` lists every position. -/
structure Game (P C : Type) where
  /-- The positions reached in one move. They do not depend on which components may be taken
  over. -/
  moves : P → List P
  /-- The component a position owns, if it is `Position::Owned`. -/
  owned : P → Option C
  /-- Every position. -/
  univ : List P
  moves_mem : ∀ p, ∀ q ∈ moves p, q ∈ univ

namespace Game

variable {P C : Type} [DecidableEq P] (g : Game P C)

/-- Entering `q` is allowed: an owned position only when its component may be taken over. The
filter of the Rust `closure`. -/
def enter (allowed : C → Bool) (q : P) : Bool :=
  match g.owned q with
  | some c => allowed c
  | none => true

/-- The positions reached from `o` taking over only components of `allowed`. -/
def reach (allowed : C → Bool) (o : P) : P → Bool :=
  closure g.moves (g.enter allowed) g.univ o

/-- The attacker breaks the target: some reached position hits it. -/
def breaks (hit : P → Bool) (allowed : C → Bool) (o : P) : Bool :=
  g.univ.any fun p => g.reach allowed o p && hit p

omit [DecidableEq P] in
theorem enter_mono {A A' : C → Bool} (hA : ∀ c, A c = true → A' c = true) (q : P)
    (h : g.enter A q = true) : g.enter A' q = true := by
  unfold enter at *
  revert h
  cases g.owned q with
  | none => exact fun _ => rfl
  | some c => exact hA c

theorem reach_iff {o : P} (ho : o ∈ g.univ) {A : C → Bool} {p : P} :
    g.reach A o p = true ↔ Reach g.moves (g.enter A) o p :=
  closure_iff ho g.moves_mem

/-- **Monotone in what may be taken over.** Allowing more components never loses a reached
position. -/
theorem reach_mono {A A' : C → Bool} (hA : ∀ c, A c = true → A' c = true) {o p : P}
    (h : g.reach A o p = true) : g.reach A' o p = true :=
  closure_mono (g.enter_mono hA) h

theorem breaks_mono (hit : P → Bool) {A A' : C → Bool} (hA : ∀ c, A c = true → A' c = true)
    {o : P} (h : g.breaks hit A o = true) : g.breaks hit A' o = true := by
  obtain ⟨p, hp, hr⟩ := List.any_eq_true.1 h
  rw [Bool.and_eq_true] at hr
  exact List.any_eq_true.2 ⟨p, hp, Bool.and_eq_true _ _ ▸ ⟨g.reach_mono hA hr.1, hr.2⟩⟩

/-- `A` is a minimal compromise set: taking over `A` breaks the target, and no smaller set
does. -/
def MinimalBreak (hit : P → Bool) (o : P) (A : C → Bool) : Prop :=
  g.breaks hit A o = true ∧
    ∀ B : C → Bool, (∀ c, B c = true → A c = true) → g.breaks hit B o = true →
      ∀ c, A c = true → B c = true

/-- **Pruning.** Every component of a minimal compromise set is owned at some position reached
when every component may be taken over. So the candidates can be cut down to the owned
positions of that one closure without losing a minimal set. -/
theorem minimal_owned_in_closure_all [DecidableEq C] {hit : P → Bool} {o : P}
    (ho : o ∈ g.univ) {A : C → Bool} (hA : g.MinimalBreak hit o A) {c : C}
    (hc : A c = true) : ∃ p, g.reach (fun _ => true) o p = true ∧ g.owned p = some c := by
  cases hany : g.univ.any fun p => g.reach (fun _ => true) o p && decide (g.owned p = some c)
  · -- No position reached under `all` owns `c`: dropping `c` from `A` changes nothing.
    have never : ∀ p, Reach g.moves (g.enter fun _ => true) o p → g.owned p ≠ some c := by
      intro p hp hpc
      have hr := (g.reach_iff ho).2 hp
      have : (g.univ.any fun p => g.reach (fun _ => true) o p && decide (g.owned p = some c))
          = true :=
        List.any_eq_true.2 ⟨p, iter_mem ho g.moves_mem hr, Bool.and_eq_true _ _ ▸ ⟨hr, decide_eq_true hpc⟩⟩
      rw [hany] at this
      exact absurd this (by decide)
    let B : C → Bool := fun c' => A c' && !decide (c' = c)
    have hBA : ∀ c', B c' = true → A c' = true := fun c' h => by
      simp only [B, Bool.and_eq_true] at h
      exact h.1
    have hreach : ∀ p, Reach g.moves (g.enter A) o p → Reach g.moves (g.enter B) o p := by
      intro p hp
      induction hp with
      | refl => exact .refl
      | @step u v hu hv hokv ih =>
        refine .step ih hv ?_
        have hall : Reach g.moves (g.enter fun _ => true) o v :=
          Reach.mono (g.enter_mono fun _ _ => rfl) (.step hu hv hokv)
        have hne := never v hall
        unfold enter at hokv ⊢
        split
        · rename_i c' hc'
          rw [hc'] at hokv
          simp only [B, hokv, Bool.true_and]
          have : c' ≠ c := fun e => hne (e ▸ hc')
          simp only [this, decide_false, Bool.not_false]
        · rfl
    have hB : g.breaks hit B o = true := by
      obtain ⟨p, hp, hr⟩ := List.any_eq_true.1 hA.1
      rw [Bool.and_eq_true] at hr
      refine List.any_eq_true.2 ⟨p, hp, Bool.and_eq_true _ _ ▸ ⟨?_, hr.2⟩⟩
      exact (g.reach_iff ho).2 (hreach p ((g.reach_iff ho).1 hr.1))
    have := hA.2 B hBA hB c hc
    simp only [B, decide_true, Bool.not_true, Bool.and_false] at this
    exact absurd this (by decide)
  · obtain ⟨p, _, hp⟩ := List.any_eq_true.1 hany
    rw [Bool.and_eq_true] at hp
    exact ⟨p, hp.1, of_decide_eq_true hp.2⟩

/-- **Pruning keeps every verdict.** Let `U` hold `A` (in Rust, every compromisable component)
and `K` hold every component owned at a position reached under `U` (the candidates). If taking
over `A` breaks the target, so does taking over only the members of `A` in `K`: no set outside
the candidates is needed to find the smallest breaking set. -/
theorem breaks_restrict {hit : P → Bool} {o : P} (ho : o ∈ g.univ) {A U K : C → Bool}
    (hAU : ∀ c, A c = true → U c = true)
    (hK : ∀ p c, g.reach U o p = true → g.owned p = some c → K c = true)
    (h : g.breaks hit A o = true) : g.breaks hit (fun c => A c && K c) o = true := by
  have hreach : ∀ p, Reach g.moves (g.enter A) o p →
      Reach g.moves (g.enter fun c => A c && K c) o p := by
    intro p hp
    induction hp with
    | refl => exact .refl
    | @step u v hu hv hokv ih =>
      refine .step ih hv ?_
      have hU : g.reach U o v = true :=
        (g.reach_iff ho).2 (Reach.mono (g.enter_mono hAU) (.step hu hv hokv))
      unfold enter at hokv ⊢
      split
      · rename_i c hc
        rw [hc] at hokv
        have hA : A c = true := hokv
        show (A c && K c) = true
        rw [hA, hK v c hU hc]
        rfl
      · rfl
  obtain ⟨p, hp, hr⟩ := List.any_eq_true.1 h
  rw [Bool.and_eq_true] at hr
  refine List.any_eq_true.2 ⟨p, hp, Bool.and_eq_true _ _ ▸ ⟨?_, hr.2⟩⟩
  exact (g.reach_iff ho).2 (hreach p ((g.reach_iff ho).1 hr.1))

/-- The predicate `minimal_sets` is handed: candidate indices `S` (into `cand`) break the
target. It is upward closed, so `Minimal.pred_iff_covered` applies to it. -/
def breaksIdx [DecidableEq C] (hit : P → Bool) (o : P) (cand : List C) (S : List Nat) : Bool :=
  g.breaks hit (fun c => S.any fun i => decide (cand[i]? = some c)) o

theorem breaksIdx_upClosed [DecidableEq C] (hit : P → Bool) (o : P) (cand : List C) :
    Minimal.UpClosed cand.length (g.breaksIdx hit o cand) := by
  intro S T _ hST h
  apply g.breaks_mono hit _ h
  intro c hc
  obtain ⟨i, hi, he⟩ := List.any_eq_true.1 hc
  exact List.any_eq_true.2 ⟨i, hST.subset hi, he⟩

end Game

end Infracle
