(** SafrSSL M6 Tier 4 Zero-Axiom Rocq Theory: TLS 1.3 Key Schedule (SafrSSL#18).
    Covers RFC 8446 §7 and RFC 9001 §6.1:
      - Exact 15 ASCII label tables matching src/Tls13/KeySchedule.clef
      - Injectivity of HkdfLabel wire serialization and all-pairs label domain separation
      - 2-stage RFC 8446 secret hierarchy (hs_sec -> derived_ms -> ms_sec) matching
        src/Tls13/KeySchedule.clef:1147-1246 under finite-domain HkdfDomainSeparatedOn
      - Monotonic epoch schedule, horizon-bounded KeyUpdate ratcheting (matching finite-width
        secret states), and a unified fixed-width 32-byte witness instantiating the SAME
        hkdf_expand and derived ratchet for both ratchet and 2-stage session domains
      - Multi-step quantitative forward-secrecy reduction over an explicit Admissible
        adversary class (closed under fs_to_owf_inverter) with a nontrivial witness
        satisfying eps_owf = 1 < 2 = length challenges
      - Multi-epoch and consecutive-record AEAD (key, nonce) uniqueness composing directly
        with SafrSslTier2Bridge.tls13_distinct_seq64_yield_distinct_nonces and
        SafrSslTier2Bridge.tls13_step_nonce_distinct. *)

From Stdlib Require Import ZArith Bool List Lia Arith.
From SafrSslProofs Require Import SafrSslTier2Bridge.
Import ListNotations.
Open Scope Z_scope.

(** 1. Exact RFC 8446 §7 / RFC 9001 §6.1 ASCII labels matching src/Tls13/KeySchedule.clef *)

Definition tls13_prefix : list Z := [ 116; 108; 115; 49; 51; 32 ]. (* "tls13 " *)

Definition lbl_derived : list Z := [ 100; 101; 114; 105; 118; 101; 100 ].
Definition lbl_c_hs_traffic : list Z := [ 99; 32; 104; 115; 32; 116; 114; 97; 102; 102; 105; 99 ].
Definition lbl_s_hs_traffic : list Z := [ 115; 32; 104; 115; 32; 116; 114; 97; 102; 102; 105; 99 ].
Definition lbl_c_ap_traffic : list Z := [ 99; 32; 97; 112; 32; 116; 114; 97; 102; 102; 105; 99 ].
Definition lbl_s_ap_traffic : list Z := [ 115; 32; 97; 112; 32; 116; 114; 97; 102; 102; 105; 99 ].
Definition lbl_exp_master : list Z := [ 101; 120; 112; 32; 109; 97; 115; 116; 101; 114 ].
Definition lbl_res_master : list Z := [ 114; 101; 115; 32; 109; 97; 115; 116; 101; 114 ].
Definition lbl_traffic_upd : list Z := [ 116; 114; 97; 102; 102; 105; 99; 32; 117; 112; 100 ].
Definition lbl_quic_ku : list Z := [ 113; 117; 105; 99; 32; 107; 117 ].
Definition lbl_finished : list Z := [ 102; 105; 110; 105; 115; 104; 101; 100 ].
Definition lbl_key : list Z := [ 107; 101; 121 ].
Definition lbl_iv : list Z := [ 105; 118 ].
Definition lbl_exporter : list Z := [ 101; 120; 112; 111; 114; 116; 101; 114 ].
Definition lbl_resumption : list Z := [ 114; 101; 115; 117; 109; 112; 116; 105; 111; 110 ].
Definition lbl_res_binder : list Z := [ 114; 101; 115; 32; 98; 105; 110; 100; 101; 114 ].

Definition all_tls13_labels : list (list Z) :=
  [ lbl_derived;
    lbl_c_hs_traffic;
    lbl_s_hs_traffic;
    lbl_c_ap_traffic;
    lbl_s_ap_traffic;
    lbl_exp_master;
    lbl_res_master;
    lbl_traffic_upd;
    lbl_quic_ku;
    lbl_finished;
    lbl_key;
    lbl_iv;
    lbl_exporter;
    lbl_resumption;
    lbl_res_binder ].

(** 2. Exact HkdfLabel wire encoding and injectivity *)

Definition encode_u16_be (n : Z) : list Z :=
  [ (n / 256) mod 256; n mod 256 ].

Definition encode_hkdf_label (out_len : Z) (label ctx : list Z) : list Z :=
  encode_u16_be out_len
  ++ [ Z.of_nat (length (tls13_prefix ++ label)) ]
  ++ (tls13_prefix ++ label)
  ++ [ Z.of_nat (length ctx) ]
  ++ ctx.

Lemma encode_u16_be_injective :
  forall n1 n2 : Z,
    0 <= n1 < 65536 ->
    0 <= n2 < 65536 ->
    encode_u16_be n1 = encode_u16_be n2 ->
    n1 = n2.
Proof.
  intros n1 n2 H1 H2 Heq.
  unfold encode_u16_be in Heq.
  injection Heq as Hhi Hlo.
  rewrite (Z.mod_small (n1 / 256) 256) in Hhi by (split; [apply Z.div_pos | apply Z.div_lt_upper_bound]; lia).
  rewrite (Z.mod_small (n2 / 256) 256) in Hhi by (split; [apply Z.div_pos | apply Z.div_lt_upper_bound]; lia).
  rewrite (Z.div_mod n1 256) by lia.
  rewrite (Z.div_mod n2 256) by lia.
  lia.
Qed.

Lemma app_eq_len_split :
  forall (A : Type) (l1 l2 r1 r2 : list A),
    length l1 = length l2 ->
    l1 ++ r1 = l2 ++ r2 ->
    l1 = l2 /\ r1 = r2.
Proof.
  intros A l1.
  induction l1 as [| x xs IH]; intros l2 r1 r2 Hlen Happ.
  - destruct l2; simpl in Hlen; [split; [reflexivity | exact Happ] | discriminate].
  - destruct l2 as [| y ys]; simpl in Hlen; [discriminate |].
    simpl in Happ. injection Happ as Hxy Hrest.
    subst y.
    destruct (IH ys r1 r2 ltac:(lia) Hrest) as [Hxs Hr].
    subst ys. split; [reflexivity | exact Hr].
Qed.

Theorem hkdf_label_encoding_injective :
  forall len1 len2 : Z, forall lbl1 lbl2 ctx1 ctx2 : list Z,
    0 <= len1 < 65536 ->
    0 <= len2 < 65536 ->
    Z.of_nat (length (tls13_prefix ++ lbl1)) < 256 ->
    Z.of_nat (length (tls13_prefix ++ lbl2)) < 256 ->
    Z.of_nat (length ctx1) < 256 ->
    Z.of_nat (length ctx2) < 256 ->
    encode_hkdf_label len1 lbl1 ctx1 = encode_hkdf_label len2 lbl2 ctx2 ->
    len1 = len2 /\ lbl1 = lbl2 /\ ctx1 = ctx2.
Proof.
  intros len1 len2 lbl1 lbl2 ctx1 ctx2 H1 H2 Hl1 Hl2 Hc1 Hc2 Heq.
  unfold encode_hkdf_label in Heq.
  repeat rewrite <- app_assoc in Heq.
  destruct (app_eq_len_split Z (encode_u16_be len1) (encode_u16_be len2) _ _ eq_refl Heq)
    as [HlenBytes Hrest1].
  assert (Hlen : len1 = len2) by (apply encode_u16_be_injective; assumption).
  simpl in Hrest1.
  injection Hrest1 as Hflen Hrest2.
  assert (HlblLen : length lbl1 = length lbl2).
  {
    repeat apply Pos.succ_inj in Hflen.
    apply (f_equal Pos.to_nat) in Hflen.
    repeat rewrite SuccNat2Pos.id_succ in Hflen.
    lia.
  }
  destruct (app_eq_len_split Z lbl1 lbl2 _ _ HlblLen Hrest2)
    as [Hlbl Hrest3].
  simpl in Hrest3.
  injection Hrest3 as _ Hctx.
  repeat split; assumption.
Qed.

(** 3. All 15 RFC 8446 / RFC 9001 labels are pairwise distinct *)

Theorem tls13_all_15_labels_pairwise_distinct :
  lbl_c_ap_traffic <> lbl_s_ap_traffic /\
  NoDup all_tls13_labels /\
  length all_tls13_labels = 15%nat /\
  lbl_c_hs_traffic <> lbl_s_hs_traffic /\
  lbl_c_hs_traffic <> lbl_c_ap_traffic /\
  lbl_exp_master <> lbl_res_master /\
  lbl_traffic_upd <> lbl_quic_ku /\
  lbl_key <> lbl_iv /\
  lbl_finished <> lbl_key /\
  lbl_finished <> lbl_iv.
Proof.
  split.
  - intro H. discriminate H.
  - split.
    + unfold all_tls13_labels, lbl_derived, lbl_c_hs_traffic, lbl_s_hs_traffic,
             lbl_c_ap_traffic, lbl_s_ap_traffic, lbl_exp_master, lbl_res_master,
             lbl_traffic_upd, lbl_quic_ku, lbl_finished, lbl_key, lbl_iv,
             lbl_exporter, lbl_resumption, lbl_res_binder.
      repeat (constructor; [simpl; intuition discriminate |]).
      constructor.
    + repeat split; try reflexivity; discriminate.
Qed.

Theorem tls13_hkdf_label_domain_separation :
  forall len1 len2 : Z, forall lbl1 lbl2 ctx1 ctx2 : list Z,
    0 <= len1 < 65536 ->
    0 <= len2 < 65536 ->
    Z.of_nat (length (tls13_prefix ++ lbl1)) < 256 ->
    Z.of_nat (length (tls13_prefix ++ lbl2)) < 256 ->
    Z.of_nat (length ctx1) < 256 ->
    Z.of_nat (length ctx2) < 256 ->
    lbl1 <> lbl2 ->
    encode_hkdf_label len1 lbl1 ctx1 <> encode_hkdf_label len2 lbl2 ctx2.
Proof.
  intros len1 len2 lbl1 lbl2 ctx1 ctx2 H1 H2 Hl1 Hl2 Hc1 Hc2 Hneq Heq.
  destruct (hkdf_label_encoding_injective len1 len2 lbl1 lbl2 ctx1 ctx2 H1 H2 Hl1 Hl2 Hc1 Hc2 Heq)
    as [_ [Hlbl _]].
  exact (Hneq Hlbl).
Qed.

(** 4. Finite-domain HKDF separation & 2-stage RFC 8446 secret hierarchy
       matching src/Tls13/KeySchedule.clef:1147-1246 *)

Definition HkdfDomainSeparatedOn
  (hkdf_expand : list Z -> list Z -> list Z)
  (dom : list (list Z * list Z)) : Prop :=
  forall s1 i1 s2 i2,
    In (s1, i1) dom ->
    In (s2, i2) dom ->
    (s1 <> s2 \/ i1 <> i2) ->
    hkdf_expand s1 i1 <> hkdf_expand s2 i2.

Definition derive_label
  (hkdf_expand : list Z -> list Z -> list Z)
  (sec : list Z) (out_len : Z) (lbl ctx : list Z) : list Z :=
  hkdf_expand sec (encode_hkdf_label out_len lbl ctx).

Definition session_hkdf_domain
  (hkdf_expand : list Z -> list Z -> list Z)
  (hkdf_extract : list Z -> list Z -> list Z)
  (hs_sec empty_hash zeros_hlen : list Z)
  (hlen klen : Z) (ctx_hs ctx_ap ctx_res : list Z) : list (list Z * list Z) :=
  let derived_ms := derive_label hkdf_expand hs_sec hlen lbl_derived empty_hash in
  let ms_sec := hkdf_extract derived_ms zeros_hlen in
  let c_ap := derive_label hkdf_expand ms_sec hlen lbl_c_ap_traffic ctx_ap in
  [ (hs_sec, encode_hkdf_label hlen lbl_derived empty_hash);
    (hs_sec, encode_hkdf_label hlen lbl_c_hs_traffic ctx_hs);
    (hs_sec, encode_hkdf_label hlen lbl_s_hs_traffic ctx_hs);
    (ms_sec, encode_hkdf_label hlen lbl_c_ap_traffic ctx_ap);
    (ms_sec, encode_hkdf_label hlen lbl_s_ap_traffic ctx_ap);
    (ms_sec, encode_hkdf_label hlen lbl_exp_master ctx_ap);
    (ms_sec, encode_hkdf_label hlen lbl_res_master ctx_res);
    (c_ap, encode_hkdf_label klen lbl_key []);
    (c_ap, encode_hkdf_label 12 lbl_iv []);
    (c_ap, encode_hkdf_label hlen lbl_traffic_upd []);
    (c_ap, encode_hkdf_label hlen lbl_quic_ku []) ].

Theorem tls13_traffic_key_role_and_epoch_independence :
  forall (hkdf_expand : list Z -> list Z -> list Z)
         (hkdf_extract : list Z -> list Z -> list Z)
         (hs_sec empty_hash zeros_hlen : list Z)
         (hlen klen : Z) (ctx_hs ctx_ap ctx_res : list Z),
    let derived_ms := derive_label hkdf_expand hs_sec hlen lbl_derived empty_hash in
    let ms_sec := hkdf_extract derived_ms zeros_hlen in
    let c_hs := derive_label hkdf_expand hs_sec hlen lbl_c_hs_traffic ctx_hs in
    let s_hs := derive_label hkdf_expand hs_sec hlen lbl_s_hs_traffic ctx_hs in
    let c_ap := derive_label hkdf_expand ms_sec hlen lbl_c_ap_traffic ctx_ap in
    let s_ap := derive_label hkdf_expand ms_sec hlen lbl_s_ap_traffic ctx_ap in
    let exp_m := derive_label hkdf_expand ms_sec hlen lbl_exp_master ctx_ap in
    let res_m := derive_label hkdf_expand ms_sec hlen lbl_res_master ctx_res in
    0 <= hlen < 65536 ->
    0 <= klen < 65536 ->
    Z.of_nat (length ctx_hs) < 256 ->
    Z.of_nat (length ctx_ap) < 256 ->
    Z.of_nat (length ctx_res) < 256 ->
    HkdfDomainSeparatedOn hkdf_expand
      (session_hkdf_domain hkdf_expand hkdf_extract hs_sec empty_hash zeros_hlen hlen klen ctx_hs ctx_ap ctx_res) ->
    derive_label hkdf_expand c_ap klen lbl_key [] <>
      derive_label hkdf_expand c_ap 12 lbl_iv [] /\
    c_hs <> s_hs /\
    c_ap <> s_ap /\
    c_hs <> c_ap /\
    exp_m <> res_m /\
    derive_label hkdf_expand c_ap hlen lbl_traffic_upd [] <>
      derive_label hkdf_expand c_ap hlen lbl_quic_ku [].
Proof.
  intros hkdf_expand hkdf_extract hs_sec empty_hash zeros_hlen hlen klen ctx_hs ctx_ap ctx_res
         derived_ms ms_sec c_hs s_hs c_ap s_ap exp_m res_m Hh Hk Hchs Hcap Hcres Hsep.
  unfold derive_label, c_hs, s_hs, c_ap, s_ap, exp_m, res_m, ms_sec, derived_ms.
  repeat split;
    (apply Hsep;
     [ unfold session_hkdf_domain; simpl; tauto
     | unfold session_hkdf_domain; simpl; tauto
     | right; apply tls13_hkdf_label_domain_separation;
       try assumption; try lia; simpl; try lia; discriminate ]).
Qed.

(** 5. Monotonic epoch schedule and horizon-bounded KeyUpdate ratcheting *)

Inductive KeyScheduleEpoch : Type :=
  | EpochInitial
  | EpochEarly
  | EpochHandshake
  | EpochMaster
  | EpochRetired.

Definition epoch_rank (e : KeyScheduleEpoch) : Z :=
  match e with
  | EpochInitial => 0
  | EpochEarly => 1
  | EpochHandshake => 2
  | EpochMaster => 3
  | EpochRetired => 4
  end.

Definition step_epoch (e : KeyScheduleEpoch) (advance err : bool) : KeyScheduleEpoch :=
  match e with
  | EpochRetired => EpochRetired
  | EpochInitial => if err then EpochRetired else if advance then EpochEarly else EpochInitial
  | EpochEarly => if err then EpochRetired else if advance then EpochHandshake else EpochEarly
  | EpochHandshake => if err then EpochRetired else if advance then EpochMaster else EpochHandshake
  | EpochMaster => if err then EpochRetired else EpochMaster
  end.

Theorem tls13_epoch_rank_monotone_and_retired_absorbing :
  (forall e adv err, epoch_rank e <= epoch_rank (step_epoch e adv err)) /\
  (forall adv err, step_epoch EpochRetired adv err = EpochRetired) /\
  (forall e adv, step_epoch e adv true = EpochRetired).
Proof.
  repeat split; intros; destruct e; try destruct adv; try destruct err; simpl; try reflexivity; lia.
Qed.

Fixpoint iter_ratchet (step : list Z -> list Z) (n : nat) (s : list Z) : list Z :=
  match n with
  | O => s
  | S n' => iter_ratchet step n' (step s)
  end.

Lemma iter_ratchet_add :
  forall step n m s,
    iter_ratchet step (n + m) s = iter_ratchet step m (iter_ratchet step n s).
Proof.
  intros step n.
  induction n as [| n' IH]; intros m s; simpl.
  - reflexivity.
  - apply IH.
Qed.

(* Horizon-bounded acyclicity: compatible with fixed-width 32/48-byte secret spaces. *)
Record BoundedRatchetNoCycle (step : list Z -> list Z) (s0 : list Z) (max_gen : nat) : Prop := {
  bounded_ratchet_no_cycle :
    forall (g d : nat),
      (g < max_gen)%nat ->
      (0 < d)%nat ->
      (g + d < max_gen)%nat ->
      iter_ratchet step d (iter_ratchet step g s0) <> iter_ratchet step g s0
}.

Definition ratchet_key_domain
  (hkdf_expand : list Z -> list Z -> list Z)
  (step : list Z -> list Z) (s0 : list Z) (max_gen : nat) : list (list Z * list Z) :=
  map (fun g => (iter_ratchet step g s0, encode_hkdf_label 32 lbl_key [])) (seq 0 max_gen).

Theorem tls13_key_update_distinct_generations :
  forall (hkdf_expand : list Z -> list Z -> list Z) (hlen : Z) (lbl : list Z)
         (s0 : list Z) (max_gen g1 g2 : nat),
    let step := fun s => derive_label hkdf_expand s hlen lbl [] in
    BoundedRatchetNoCycle step s0 max_gen ->
    HkdfDomainSeparatedOn hkdf_expand (ratchet_key_domain hkdf_expand step s0 max_gen) ->
    (g1 < max_gen)%nat ->
    (g2 < max_gen)%nat ->
    g1 <> g2 ->
    iter_ratchet step g1 s0 <> iter_ratchet step g2 s0 /\
    derive_label hkdf_expand (iter_ratchet step g1 s0) 32 lbl_key [] <>
      derive_label hkdf_expand (iter_ratchet step g2 s0) 32 lbl_key [].
Proof.
  intros hkdf_expand hlen lbl s0 max_gen g1 g2 step Hnc Hsep Hg1 Hg2 Hneq.
  assert (Hsec : iter_ratchet step g1 s0 <> iter_ratchet step g2 s0).
  {
    intro Heq.
    destruct (Nat.lt_total g1 g2) as [Hlt | [Heqg | Hgt]].
    - set (d := (g2 - g1)%nat).
      assert (Hg2eq : g2 = (g1 + d)%nat) by lia.
      rewrite Hg2eq in Heq.
      rewrite iter_ratchet_add in Heq.
      symmetry in Heq.
      exact (bounded_ratchet_no_cycle _ _ _ Hnc g1 d Hg1 ltac:(lia) ltac:(lia) Heq).
    - exact (Hneq Heqg).
    - set (d := (g1 - g2)%nat).
      assert (Hg1eq : g1 = (g2 + d)%nat) by lia.
      rewrite Hg1eq in Heq.
      rewrite iter_ratchet_add in Heq.
      exact (bounded_ratchet_no_cycle _ _ _ Hnc g2 d Hg2 ltac:(lia) ltac:(lia) Heq).
  }
  split.
  - exact Hsec.
  - unfold derive_label.
    apply Hsep.
    + unfold ratchet_key_domain.
      apply in_map_iff. exists g1. split; [reflexivity | apply in_seq; lia].
    + unfold ratchet_key_domain.
      apply in_map_iff. exists g2. split; [reflexivity | apply in_seq; lia].
    + left. exact Hsec.
Qed.

(* Unified fixed-width 32-byte witness: ratchet is DERIVED directly from toy_hkdf_expand_32,
   instantiating BOTH ratchet_key_domain and 2-stage session_hkdf_domain hypotheses. *)
Definition toy_hkdf_expand_32 (sec info : list Z) : list Z :=
  [ (hd 0 sec + 1) mod 256;
    nth 9 info 0 mod 256;
    nth 10 info 0 mod 256;
    nth 11 info 0 mod 256;
    Z.of_nat (length info) mod 256 ] ++ repeat 0 27%nat.

Definition toy_extract_32 (derived zeros : list Z) : list Z := derived.
Definition toy_s0_32 : list Z := repeat 0 32%nat.
Definition toy_ratchet_32 (s : list Z) : list Z :=
  derive_label toy_hkdf_expand_32 s 32 lbl_traffic_upd [].

Lemma toy_hkdf_expand_32_len :
  forall sec info, length (toy_hkdf_expand_32 sec info) = 32%nat.
Proof.
  intros sec info. reflexivity.
Qed.

Theorem tls13_key_schedule_hypotheses_satisfiable :
  (forall sec info, length (toy_hkdf_expand_32 sec info) = 32%nat) /\
  BoundedRatchetNoCycle toy_ratchet_32 toy_s0_32 4%nat /\
  HkdfDomainSeparatedOn toy_hkdf_expand_32
    (ratchet_key_domain toy_hkdf_expand_32 toy_ratchet_32 toy_s0_32 4%nat) /\
  HkdfDomainSeparatedOn toy_hkdf_expand_32
    (session_hkdf_domain toy_hkdf_expand_32 toy_extract_32
       toy_s0_32 toy_s0_32 toy_s0_32 32 32 toy_s0_32 toy_s0_32 toy_s0_32).
Proof.
  split; [exact toy_hkdf_expand_32_len | split; [| split]].
  - constructor.
    intros g d Hg Hd Hgd.
    assert (Hg_cases : g = 0%nat \/ g = 1%nat \/ g = 2%nat) by lia.
    destruct Hg_cases as [-> | [-> | ->]];
      (assert (Hd_cases : d = 1%nat \/ d = 2%nat \/ d = 3%nat) by lia;
       destruct Hd_cases as [-> | [-> | ->]];
       try lia;
       simpl; discriminate).
  - intros s1 i1 s2 i2 Hin1 Hin2 Hdiff Heq.
    unfold ratchet_key_domain in Hin1, Hin2.
    simpl in Hin1, Hin2.
    destruct Hin1 as [H1 | [H1 | [H1 | [H1 | []]]]];
    destruct Hin2 as [H2 | [H2 | [H2 | [H2 | []]]]];
    injection H1 as Hs1 Hi1; injection H2 as Hs2 Hi2; subst s1 i1 s2 i2;
    try (destruct Hdiff as [Hd | Hd]; exact (Hd eq_refl));
    discriminate Heq.
  - intros s1 i1 s2 i2 Hin1 Hin2 Hdiff Heq.
    unfold session_hkdf_domain in Hin1, Hin2.
    simpl in Hin1, Hin2.
    destruct Hin1 as [H1 | [H1 | [H1 | [H1 | [H1 | [H1 | [H1 | [H1 | [H1 | [H1 | [H1 | []]]]]]]]]]]];
    destruct Hin2 as [H2 | [H2 | [H2 | [H2 | [H2 | [H2 | [H2 | [H2 | [H2 | [H2 | [H2 | []]]]]]]]]]]];
    injection H1 as Hs1 Hi1; injection H2 as Hs2 Hi2; subst s1 i1 s2 i2;
    try (destruct Hdiff as [Hd | Hd]; exact (Hd eq_refl));
    discriminate Heq.
Qed.

(** 6. Quantitative multi-step forward-secrecy reduction over an explicit Admissible
       adversary class (closed under fs_to_owf_inverter) + nontrivial witness *)

Fixpoint list_Z_eqb (xs ys : list Z) : bool :=
  match xs, ys with
  | [], [] => true
  | x :: xr, y :: yr => Z.eqb x y && list_Z_eqb xr yr
  | _, _ => false
  end.

Lemma list_Z_eqb_eq :
  forall xs ys : list Z,
    list_Z_eqb xs ys = true <-> xs = ys.
Proof.
  intros xs.
  induction xs as [| x xr IH]; intros ys; destruct ys as [| y yr]; simpl.
  - split; reflexivity.
  - split; discriminate.
  - split; discriminate.
  - rewrite Bool.andb_true_iff, Z.eqb_eq, IH.
    split.
    + intros [-> ->]. reflexivity.
    + intro H. injection H as -> ->. split; reflexivity.
Qed.

Definition count_pred (P : list Z -> bool) (xs : list (list Z)) : nat :=
  length (filter P xs).

Lemma count_pred_le :
  forall (P Q : list Z -> bool) (xs : list (list Z)),
    (forall s, P s = true -> Q s = true) ->
    (count_pred P xs <= count_pred Q xs)%nat.
Proof.
  intros P Q xs Himp.
  unfold count_pred.
  induction xs as [| x rest IH]; simpl.
  - lia.
  - destruct (P x) eqn:HP.
    + rewrite (Himp x HP). simpl. lia.
    + destruct (Q x); simpl; lia.
Qed.

Definition fs_recovers_prev (ratchet A : list Z -> list Z) (k : nat) (s : list Z) : bool :=
  list_Z_eqb (A (iter_ratchet ratchet (S k) s)) s.

Definition owf_inverts (ratchet B : list Z -> list Z) (s : list Z) : bool :=
  list_Z_eqb (ratchet (B (ratchet s))) (ratchet s).

Definition fs_to_owf_inverter
  (ratchet : list Z -> list Z) (k : nat) (A : list Z -> list Z) : list Z -> list Z :=
  fun y => A (iter_ratchet ratchet k y).

(* Quantitative reduction restricted to an explicit Admissible adversary class closed
   under fs_to_owf_inverter (avoiding unrestricted quantification over all functions). *)
Theorem tls13_key_update_forward_secrecy_reduction :
  forall (hkdf_expand : list Z -> list Z -> list Z) (hlen : Z)
         (k : nat) (Admissible : (list Z -> list Z) -> Prop)
         (A_fs : list Z -> list Z) (challenges : list (list Z)) (eps_owf : nat),
    let ratchet := fun s => derive_label hkdf_expand s hlen lbl_traffic_upd [] in
    (forall A, Admissible A -> Admissible (fs_to_owf_inverter ratchet k A)) ->
    Admissible A_fs ->
    (forall B : list Z -> list Z,
       Admissible B ->
       (count_pred (owf_inverts ratchet B) challenges <= eps_owf)%nat) ->
    (count_pred (fs_recovers_prev ratchet A_fs k) challenges <= eps_owf)%nat.
Proof.
  intros hkdf_expand hlen k Admissible A_fs challenges eps_owf ratchet Hclosed HAdmA Howf.
  set (B := fs_to_owf_inverter ratchet k A_fs).
  apply Nat.le_trans with (m := count_pred (owf_inverts ratchet B) challenges).
  - apply count_pred_le.
    intros s Hfs.
    unfold fs_recovers_prev in Hfs.
    apply list_Z_eqb_eq in Hfs.
    simpl in Hfs.
    unfold owf_inverts, B, fs_to_owf_inverter.
    apply list_Z_eqb_eq.
    rewrite Hfs.
    reflexivity.
  - apply Howf. exact (Hclosed A_fs HAdmA).
Qed.

(* Concrete nontrivial witness: 2 distinct 32-byte challenges, Admissible = constant
   adversaries (closed under fs_to_owf_inverter), and eps_owf = 1 < 2 = length challenges. *)
Theorem tls13_forward_secrecy_reduction_nontrivial_witness :
  let c0 := toy_s0_32 in
  let c1 := toy_ratchet_32 c0 in
  let challenges := [ c0; c1 ] in
  let Admissible := fun B : list Z -> list Z => exists c, forall y, B y = c in
  (1 < length challenges)%nat /\
  (forall A, Admissible A -> Admissible (fs_to_owf_inverter toy_ratchet_32 1%nat A)) /\
  (forall B, Admissible B ->
     (count_pred (owf_inverts toy_ratchet_32 B) challenges <= 1)%nat).
Proof.
  intros c0 c1 challenges Admissible.
  split; [simpl; lia | split].
  - intros A [c Hconst]. exists c. intros y. unfold fs_to_owf_inverter. apply Hconst.
  - intros B [c Hconst].
    unfold count_pred, challenges. simpl.
    unfold owf_inverts. rewrite !Hconst.
    destruct (list_Z_eqb (toy_ratchet_32 c) (toy_ratchet_32 c0)) eqn:E0;
    destruct (list_Z_eqb (toy_ratchet_32 c) (toy_ratchet_32 c1)) eqn:E1;
    simpl; try lia.
    apply list_Z_eqb_eq in E0.
    apply list_Z_eqb_eq in E1.
    exfalso.
    rewrite E0 in E1.
    discriminate E1.
Qed.

(** 7. Multi-epoch AEAD (key, nonce) uniqueness composing SafrSslTier2Bridge.v *)

Theorem tls13_multi_epoch_aead_key_nonce_uniqueness :
  forall (epoch_key : nat -> list Z) (epoch_iv : nat -> Z),
    (forall e1 e2 : nat, e1 <> e2 -> epoch_key e1 <> epoch_key e2) ->
    forall e1 e2 : nat, forall hi1 lo1 hi2 lo2 : Z,
      0 <= hi1 <= max_seq_word -> 0 <= lo1 <= max_seq_word ->
      0 <= hi2 <= max_seq_word -> 0 <= lo2 <= max_seq_word ->
      (e1 <> e2 \/ seq64_val hi1 lo1 <> seq64_val hi2 lo2) ->
      (epoch_key e1, Z.lxor (epoch_iv e1) (seq64_val hi1 lo1)) <>
        (epoch_key e2, Z.lxor (epoch_iv e2) (seq64_val hi2 lo2)).
Proof.
  intros epoch_key epoch_iv HkeyInj e1 e2 hi1 lo1 hi2 lo2 Hh1 Hl1 Hh2 Hl2 Hdiff Heq.
  injection Heq as Hkeq Hneq.
  destruct Hdiff as [Hediff | Hsdiff].
  - exact (HkeyInj e1 e2 Hediff Hkeq).
  - assert (He12 : e1 = e2) by
      (destruct (Nat.eq_dec e1 e2) as [H | H]; [exact H | exfalso; exact (HkeyInj e1 e2 H Hkeq)]).
    subst e2.
    destruct (Z.lt_total (seq64_val hi1 lo1) (seq64_val hi2 lo2)) as [Hlt | [HseqEq | Hgt]].
    + exact (tls13_distinct_seq64_yield_distinct_nonces (epoch_iv e1) hi1 lo1 hi2 lo2 Hh1 Hl1 Hh2 Hl2 Hlt Hneq).
    + exact (Hsdiff HseqEq).
    + symmetry in Hneq.
      exact (tls13_distinct_seq64_yield_distinct_nonces (epoch_iv e1) hi2 lo2 hi1 lo1 Hh2 Hl2 Hh1 Hl1 Hgt Hneq).
Qed.

Theorem tls13_consecutive_record_key_nonce_distinct :
  forall (epoch_key : list Z) (iv hi lo : Z),
    0 <= hi <= max_seq_word ->
    0 <= lo <= max_seq_word ->
    ~ (hi = max_seq_word /\ lo = max_seq_word) ->
    (epoch_key, Z.lxor iv (seq64_val hi lo)) <>
      (epoch_key, Z.lxor iv (seq64_val (next_seq_hi hi lo) (next_seq_lo hi lo))).
Proof.
  intros epoch_key iv hi lo Hhi Hlo Hnotmax Heq.
  injection Heq as Hn.
  exact (tls13_step_nonce_distinct iv hi lo Hhi Hlo Hnotmax Hn).
Qed.

Theorem tls13_ratcheted_stream_aead_key_nonce_uniqueness :
  forall (hkdf_expand : list Z -> list Z -> list Z) (hlen : Z)
         (s0 : list Z) (epoch_iv : nat -> Z) (max_gen : nat),
    let step := fun s => derive_label hkdf_expand s hlen lbl_traffic_upd [] in
    let epoch_key := fun g => derive_label hkdf_expand (iter_ratchet step g s0) 32 lbl_key [] in
    BoundedRatchetNoCycle step s0 max_gen ->
    HkdfDomainSeparatedOn hkdf_expand (ratchet_key_domain hkdf_expand step s0 max_gen) ->
    forall g1 g2 : nat, forall hi1 lo1 hi2 lo2 : Z,
      (g1 < max_gen)%nat -> (g2 < max_gen)%nat ->
      0 <= hi1 <= max_seq_word -> 0 <= lo1 <= max_seq_word ->
      0 <= hi2 <= max_seq_word -> 0 <= lo2 <= max_seq_word ->
      (g1 <> g2 \/ seq64_val hi1 lo1 <> seq64_val hi2 lo2) ->
      (epoch_key g1, Z.lxor (epoch_iv g1) (seq64_val hi1 lo1)) <>
        (epoch_key g2, Z.lxor (epoch_iv g2) (seq64_val hi2 lo2)).
Proof.
  intros hkdf_expand hlen s0 epoch_iv max_gen step epoch_key Hnc Hsep
         g1 g2 hi1 lo1 hi2 lo2 Hg1 Hg2 Hh1 Hl1 Hh2 Hl2 Hdiff Heq.
  injection Heq as Hkeq Hneq.
  destruct Hdiff as [Hgdiff | Hsdiff].
  - exact (proj2 (tls13_key_update_distinct_generations hkdf_expand hlen lbl_traffic_upd s0 max_gen g1 g2 Hnc Hsep Hg1 Hg2 Hgdiff) Hkeq).
  - assert (Hg12 : g1 = g2) by
      (destruct (Nat.eq_dec g1 g2) as [H | H];
       [exact H
       | exfalso; exact (proj2 (tls13_key_update_distinct_generations hkdf_expand hlen lbl_traffic_upd s0 max_gen g1 g2 Hnc Hsep Hg1 Hg2 H) Hkeq)]).
    subst g2.
    destruct (Z.lt_total (seq64_val hi1 lo1) (seq64_val hi2 lo2)) as [Hlt | [HseqEq | Hgt]].
    + exact (tls13_distinct_seq64_yield_distinct_nonces (epoch_iv g1) hi1 lo1 hi2 lo2 Hh1 Hl1 Hh2 Hl2 Hlt Hneq).
    + exact (Hsdiff HseqEq).
    + symmetry in Hneq.
      exact (tls13_distinct_seq64_yield_distinct_nonces (epoch_iv g1) hi2 lo2 hi1 lo1 Hh2 Hl2 Hh1 Hl1 Hgt Hneq).
Qed.
