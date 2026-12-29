(** SafrSSL M6 Tier 4 Zero-Axiom Rocq Theory: Hybrid Combiner & Downgrade Resistance (SafrSSL#18).
    Covers RFC 10024 X25519MLKEM768, pure ML-KEM-768/1024, RFC 8446 §§4.1.3/4.4.3:
      - Exact NamedGroup codes, share/secret lengths, downgrade sentinels, and CertVerify contexts
      - RFC 10024 combiner concatenation length and injectivity
      - Finite-sample (N > 0) admissible-distinguisher game-hop reductions referencing
        combine_x25519_mlkem768 and pure_mlkem_derived_secret via triangle inequality and
        distinguisher composition, with a concrete N = 4 nontrivial instantiation witness
        (full probabilistic pRHL IND-CCA2 games remain deferred to Clutch/Approxis T4b)
      - Exact per-profile cipher-suite admission matching src/Policy/Policy.clef:269-287,383-401
        (CNSA-2.0 admits only TLS_AES_256_GCM_SHA384; PurePQ/PqStrict block AES-128 even on opt-in)
      - Unified accept_authenticated_transcript predicate binding tr_cert_verify_bytes to
        encode_cert_verify_msg tr_cv_alg tr_cv_sig, distinct CH..Cert vs CH..CertVerify
        transcript snapshots, and both contrapositive exclusion and soundness theorems. *)

From Stdlib Require Import ZArith Bool List Lia.
From SafrSslProofs Require Import SafrSslTier2Bridge.
Import ListNotations.
Open Scope Z_scope.

(** 1. Exact wire codes matching src/Tls13/Tls13.clef and src/Tls13/HandshakeCodec.clef *)

Definition tls_version_13 : Z := 772. (* 0x0304 *)
Definition tls_version_12 : Z := 771. (* 0x0303 *)
Definition tls_version_11 : Z := 770. (* 0x0302 *)
Definition tls_version_10 : Z := 769. (* 0x0301 *)

Definition group_x25519_mlkem768 : Z := 4588. (* 0x11EC *)
Definition group_mlkem768 : Z := 513.         (* 0x0201 *)
Definition group_mlkem1024 : Z := 514.        (* 0x0202 *)

Definition group_secp256r1 : Z := 23.           (* 0x0017 *)
Definition group_secp384r1 : Z := 24.           (* 0x0018 *)
Definition group_secp521r1 : Z := 25.           (* 0x0019 *)
Definition group_x25519 : Z := 29.              (* 0x001D *)
Definition group_x448 : Z := 30.                (* 0x001E *)
Definition group_ffdhe2048 : Z := 256.          (* 0x0100 *)
Definition group_ffdhe8192 : Z := 260.          (* 0x0104 *)
Definition group_mlkem512 : Z := 512.           (* 0x0200 *)
Definition group_secp256r1_mlkem768 : Z := 4587.  (* 0x11EB *)
Definition group_secp384r1_mlkem1024 : Z := 4589. (* 0x11ED *)

(* Exact src/Tls13/HandshakeCodec.clef "DOWNGRD" prefix *)
Definition downgrade_prefix : list Z := [ 68; 79; 87; 78; 71; 82; 68 ].

(* Exact src/Tls13/HandshakeCodec.clef 33-byte CertificateVerify contexts *)
Definition server_cert_verify_ctx : list Z :=
  [ 84; 76; 83; 32; 49; 46; 51; 44; 32; 115; 101; 114; 118; 101; 114; 32;
    67; 101; 114; 116; 105; 102; 105; 99; 97; 116; 101; 86; 101; 114; 105; 102; 121 ].

Definition client_cert_verify_ctx : list Z :=
  [ 84; 76; 83; 32; 49; 46; 51; 44; 32; 99; 108; 105; 101; 110; 116; 32;
    67; 101; 114; 116; 105; 102; 105; 99; 97; 116; 101; 86; 101; 114; 105; 102; 121 ].

(** 2. Exact key-share and shared-secret lengths *)

Definition client_share_len (g : Z) : Z :=
  if Z.eqb g group_x25519_mlkem768 then 1216
  else if Z.eqb g group_mlkem1024 then 1568
  else if Z.eqb g group_mlkem768 then 1184
  else 0.

Definition server_share_len (g : Z) : Z :=
  if Z.eqb g group_x25519_mlkem768 then 1120
  else if Z.eqb g group_mlkem1024 then 1568
  else if Z.eqb g group_mlkem768 then 1088
  else 0.

Definition shared_secret_len (g : Z) : Z :=
  if Z.eqb g group_x25519_mlkem768 then 64
  else if Z.eqb g group_mlkem1024 then 32
  else if Z.eqb g group_mlkem768 then 32
  else 0.

(** 3. RFC 10024 hybrid combiner concatenation and bijectivity *)

Definition combine_x25519_mlkem768 (ss_mlkem ss_x25519 : list Z) : list Z :=
  ss_mlkem ++ ss_x25519.

Lemma app_len_split_nat :
  forall (A : Type) (l1 l2 r1 r2 : list A),
    length l1 = length l2 ->
    l1 ++ r1 = l2 ++ r2 ->
    l1 = l2 /\ r1 = r2.
Proof.
  intros A l1.
  induction l1 as [| x xs IH]; intros l2 r1 r2 Hlen Happ.
  - destruct l2; simpl in Hlen; [split; [reflexivity | exact Happ] | discriminate].
  - destruct l2 as [| y ys]; simpl in Hlen; [discriminate |].
    simpl in Happ. injection Happ as Hxy Hrest. subst y.
    destruct (IH ys r1 r2 ltac:(lia) Hrest) as [Hxs Hr].
    subst ys. split; [reflexivity | exact Hr].
Qed.

Theorem rfc10024_combiner_length_and_injective :
  forall m1 m2 x1 x2 : list Z,
    length m1 = 32%nat -> length m2 = 32%nat ->
    length x1 = 32%nat -> length x2 = 32%nat ->
    length (combine_x25519_mlkem768 m1 x1) = 64%nat /\
    firstn 32 (combine_x25519_mlkem768 m1 x1) = m1 /\
    skipn 32 (combine_x25519_mlkem768 m1 x1) = x1 /\
    (combine_x25519_mlkem768 m1 x1 = combine_x25519_mlkem768 m2 x2 -> m1 = m2 /\ x1 = x2).
Proof.
  intros m1 m2 x1 x2 Hm1 Hm2 Hx1 Hx2.
  unfold combine_x25519_mlkem768.
  split; [| split; [| split]].
  - rewrite length_app. lia.
  - rewrite firstn_app. rewrite Hm1.
    replace (32 - 32)%nat with 0%nat by lia.
    rewrite firstn_O. rewrite app_nil_r. apply firstn_all2. lia.
  - rewrite skipn_app. rewrite Hm1.
    replace (32 - 32)%nat with 0%nat by lia.
    rewrite skipn_O. rewrite skipn_all2 by lia. reflexivity.
  - intros Heq.
    apply app_len_split_nat in Heq; [exact Heq | lia].
Qed.

(** 4. Finite-sample (N > 0) admissible-distinguisher game-hop reductions
       over combine_x25519_mlkem768 and pure_mlkem_derived_secret.
       (Full probabilistic pRHL IND-CCA2 games are deferred to Clutch/Approxis T4b.) *)

Definition hybrid_derived_secret (kdf : list Z -> list Z) (m x : list Z) : list Z :=
  kdf (combine_x25519_mlkem768 m x).

Definition pure_mlkem_derived_secret (kdf : list Z -> list Z) (m : list Z) : list Z :=
  kdf m.

Definition dist_adv {A : Type} (D : A -> bool) (xs ys : list A) : Z :=
  Z.abs (Z.of_nat (length (filter D xs)) - Z.of_nat (length (filter D ys))).

Lemma dist_adv_triangle :
  forall (A : Type) (D : A -> bool) (xs ys zs : list A),
    dist_adv D xs zs <= dist_adv D xs ys + dist_adv D ys zs.
Proof.
  intros A D xs ys zs.
  unfold dist_adv.
  replace (Z.of_nat (length (filter D xs)) - Z.of_nat (length (filter D zs)))
    with ((Z.of_nat (length (filter D xs)) - Z.of_nat (length (filter D ys))) +
          (Z.of_nat (length (filter D ys)) - Z.of_nat (length (filter D zs)))) by lia.
  apply Z.abs_triangle.
Qed.

Lemma filter_map_length :
  forall (A B : Type) (D : B -> bool) (f : A -> B) (xs : list A),
    length (filter D (map f xs)) = length (filter (fun a => D (f a)) xs).
Proof.
  intros A B D f xs.
  induction xs as [| x rest IH]; simpl.
  - reflexivity.
  - destruct (D (f x)); simpl; lia.
Qed.

Lemma dist_adv_map :
  forall (A B : Type) (D : B -> bool) (f : A -> B) (xs ys : list A),
    dist_adv D (map f xs) (map f ys) = dist_adv (fun a => D (f a)) xs ys.
Proof.
  intros A B D f xs ys.
  unfold dist_adv.
  rewrite !filter_map_length.
  reflexivity.
Qed.

Lemma filter_length_le :
  forall (A : Type) (P : A -> bool) (xs : list A),
    (length (filter P xs) <= length xs)%nat.
Proof.
  intros A P xs.
  induction xs as [| x rest IH]; simpl.
  - lia.
  - destruct (P x); simpl; lia.
Qed.

Record HybridDualPrfAssumptions
  (kdf : list Z -> list Z)
  (N : nat)
  (AdmOut : (list Z -> bool) -> Prop)
  (AdmPair : (list Z * list Z -> bool) -> Prop)
  (mlkem_real mlkem_rand x25519_real x25519_rand u_ideal : list (list Z))
  (eps_mlkem eps_x25519 eps_prf_left eps_prf_right : Z) : Prop := {
  hyb_sample_nonempty : (N > 0)%nat;
  hyb_len_mr : length mlkem_real = N;
  hyb_len_mrd : length mlkem_rand = N;
  hyb_len_xr : length x25519_real = N;
  hyb_len_xrd : length x25519_rand = N;
  hyb_len_ui : length u_ideal = N;
  adm_hybrid_closure :
    forall D : list Z -> bool,
      AdmOut D ->
      AdmPair (fun p => D (hybrid_derived_secret kdf (fst p) (snd p)));
  mlkem_cca2_bound :
    forall D_pair : list Z * list Z -> bool,
      AdmPair D_pair ->
      dist_adv D_pair (combine mlkem_real x25519_real) (combine mlkem_rand x25519_real) <= eps_mlkem;
  kdf_left_prf_bound :
    forall D : list Z -> bool,
      AdmOut D ->
      dist_adv D (map (fun p => hybrid_derived_secret kdf (fst p) (snd p)) (combine mlkem_rand x25519_real)) u_ideal <= eps_prf_left;
  x25519_cdh_bound :
    forall D_pair : list Z * list Z -> bool,
      AdmPair D_pair ->
      dist_adv D_pair (combine mlkem_real x25519_real) (combine mlkem_real x25519_rand) <= eps_x25519;
  kdf_right_prf_bound :
    forall D : list Z -> bool,
      AdmOut D ->
      dist_adv D (map (fun p => hybrid_derived_secret kdf (fst p) (snd p)) (combine mlkem_real x25519_rand)) u_ideal <= eps_prf_right
}.

Theorem x25519mlkem768_ind_cca2_either_hard :
  forall kdf N AdmOut AdmPair mlkem_real mlkem_rand x25519_real x25519_rand u_ideal
         eps_mlkem eps_x25519 eps_prf_left eps_prf_right,
    HybridDualPrfAssumptions kdf N AdmOut AdmPair
      mlkem_real mlkem_rand x25519_real x25519_rand u_ideal
      eps_mlkem eps_x25519 eps_prf_left eps_prf_right ->
    forall D : list Z -> bool,
      AdmOut D ->
      dist_adv D (map (fun p => hybrid_derived_secret kdf (fst p) (snd p)) (combine mlkem_real x25519_real)) u_ideal
        <= Z.min (eps_mlkem + eps_prf_left) (eps_x25519 + eps_prf_right).
Proof.
  intros kdf N AdmOut AdmPair mr mrd xr xrd ui em ex epl epr H D HAdmD.
  set (f := fun p : list Z * list Z => hybrid_derived_secret kdf (fst p) (snd p)).
  pose proof (adm_hybrid_closure _ _ _ _ _ _ _ _ _ _ _ _ _ H D HAdmD) as HAdmP.
  apply Z.min_glb.
  - apply Z.le_trans with
      (m := dist_adv D (map f (combine mr xr)) (map f (combine mrd xr)) +
            dist_adv D (map f (combine mrd xr)) ui).
    + apply dist_adv_triangle.
    + rewrite dist_adv_map.
      pose proof (mlkem_cca2_bound _ _ _ _ _ _ _ _ _ _ _ _ _ H (fun p => D (f p)) HAdmP) as Hm.
      pose proof (kdf_left_prf_bound _ _ _ _ _ _ _ _ _ _ _ _ _ H D HAdmD) as Hl.
      change (dist_adv D (map f (combine mrd xr)) ui <= epl) in Hl.
      exact (Z.add_le_mono _ _ _ _ Hm Hl).
  - apply Z.le_trans with
      (m := dist_adv D (map f (combine mr xr)) (map f (combine mr xrd)) +
            dist_adv D (map f (combine mr xrd)) ui).
    + apply dist_adv_triangle.
    + rewrite dist_adv_map.
      pose proof (x25519_cdh_bound _ _ _ _ _ _ _ _ _ _ _ _ _ H (fun p => D (f p)) HAdmP) as Hx.
      pose proof (kdf_right_prf_bound _ _ _ _ _ _ _ _ _ _ _ _ _ H D HAdmD) as Hr.
      change (dist_adv D (map f (combine mr xrd)) ui <= epr) in Hr.
      exact (Z.add_le_mono _ _ _ _ Hx Hr).
Qed.

Theorem x25519mlkem768_survives_broken_component :
  forall kdf N AdmOut AdmPair mlkem_real mlkem_rand x25519_real x25519_rand u_ideal
         eps_mlkem eps_x25519 eps_prf_left eps_prf_right,
    HybridDualPrfAssumptions kdf N AdmOut AdmPair
      mlkem_real mlkem_rand x25519_real x25519_rand u_ideal
      eps_mlkem eps_x25519 eps_prf_left eps_prf_right ->
    forall D : list Z -> bool,
      AdmOut D ->
      (eps_x25519 = Z.of_nat N ->
         dist_adv D (map (fun p => hybrid_derived_secret kdf (fst p) (snd p)) (combine mlkem_real x25519_real)) u_ideal
           <= eps_mlkem + eps_prf_left) /\
      (eps_mlkem = Z.of_nat N ->
         dist_adv D (map (fun p => hybrid_derived_secret kdf (fst p) (snd p)) (combine mlkem_real x25519_real)) u_ideal
           <= eps_x25519 + eps_prf_right).
Proof.
  intros kdf N AdmOut AdmPair mr mrd xr xrd ui em ex epl epr H D HAdmD.
  pose proof (x25519mlkem768_ind_cca2_either_hard kdf N AdmOut AdmPair mr mrd xr xrd ui em ex epl epr H D HAdmD) as Hmin.
  split; intros _.
  - eapply Z.le_trans; [exact Hmin | apply Z.le_min_l].
  - eapply Z.le_trans; [exact Hmin | apply Z.le_min_r].
Qed.

Record PureMlKemAssumptions
  (kdf : list Z -> list Z)
  (N : nat)
  (AdmOut : (list Z -> bool) -> Prop)
  (AdmIn : (list Z -> bool) -> Prop)
  (mlkem_real mlkem_rand u_ideal : list (list Z))
  (eps_mlkem eps_kdf_prf : Z) : Prop := {
  pure_sample_nonempty : (N > 0)%nat;
  pure_len_mr : length mlkem_real = N;
  pure_len_mrd : length mlkem_rand = N;
  pure_len_ui : length u_ideal = N;
  adm_pure_closure :
    forall D : list Z -> bool,
      AdmOut D ->
      AdmIn (fun m => D (pure_mlkem_derived_secret kdf m));
  pure_mlkem_cca2_bound :
    forall D_kem : list Z -> bool,
      AdmIn D_kem ->
      dist_adv D_kem mlkem_real mlkem_rand <= eps_mlkem;
  pure_kdf_prf_bound :
    forall D : list Z -> bool,
      AdmOut D ->
      dist_adv D (map (pure_mlkem_derived_secret kdf) mlkem_rand) u_ideal <= eps_kdf_prf
}.

Theorem pure_mlkem_ind_cca2_kdf_preservation :
  forall kdf N AdmOut AdmIn mlkem_real mlkem_rand u_ideal eps_mlkem eps_kdf_prf,
    PureMlKemAssumptions kdf N AdmOut AdmIn mlkem_real mlkem_rand u_ideal eps_mlkem eps_kdf_prf ->
    forall D : list Z -> bool,
      AdmOut D ->
      dist_adv D (map (pure_mlkem_derived_secret kdf) mlkem_real) u_ideal <= eps_mlkem + eps_kdf_prf.
Proof.
  intros kdf N AdmOut AdmIn mr mrd ui em ek H D HAdmD.
  pose proof (adm_pure_closure _ _ _ _ _ _ _ _ _ H D HAdmD) as HAdmI.
  apply Z.le_trans with
    (m := dist_adv D (map (pure_mlkem_derived_secret kdf) mr) (map (pure_mlkem_derived_secret kdf) mrd) +
          dist_adv D (map (pure_mlkem_derived_secret kdf) mrd) ui).
  - apply dist_adv_triangle.
  - rewrite dist_adv_map.
    pose proof (pure_mlkem_cca2_bound _ _ _ _ _ _ _ _ _ H (fun m => D (pure_mlkem_derived_secret kdf m)) HAdmI) as Hm.
    pose proof (pure_kdf_prf_bound _ _ _ _ _ _ _ _ _ H D HAdmD) as Hk.
    exact (Z.add_le_mono _ _ _ _ Hm Hk).
Qed.

(* Concrete nontrivial N = 4 witness: broken X25519 (eps_x25519 = 4 = N),
   hybrid bound Z.min (0 + 1) (4 + 1) = 1 < 4 = N, pure ML-KEM bound 0 + 1 = 1 < 4 = N. *)
Lemma hd0_kdf_witness_dist :
  let s_a := repeat 0 32%nat in
  let s_b := 1 :: repeat 0 31%nat in
  forall (D : list Z -> bool),
    dist_adv D [ s_a; s_a; s_a; s_a ] [ s_a; s_a; s_a; s_b ] <= 1.
Proof.
  intros s_a s_b D.
  unfold dist_adv. simpl.
  destruct (D s_a), (D s_b); simpl; lia.
Qed.

Theorem hybrid_and_pure_mlkem_game_hops_nontrivial_witness :
  let s_a := repeat 0 32%nat in
  let s_b := 1 :: repeat 0 31%nat in
  let kdf := fun bs : list Z => [ hd 0 bs ] ++ repeat 0 31%nat in
  let mr := [ s_a; s_a; s_a; s_a ] in
  let mrd := [ s_a; s_a; s_a; s_a ] in
  let xr := [ s_a; s_a; s_a; s_a ] in
  let xrd := [ s_b; s_b; s_b; s_b ] in
  let ui := [ s_a; s_a; s_a; s_b ] in
  let AdmOut := fun D : list Z -> bool => forall x y, hd 0 x = hd 0 y -> D x = D y in
  let AdmPair := fun Dp : list Z * list Z -> bool =>
                   forall p1 p2,
                     Nat.eqb (length (fst p1)) 0%nat = Nat.eqb (length (fst p2)) 0%nat ->
                     hd 0 (fst p1) = hd 0 (fst p2) ->
                     hd 0 (snd p1) = hd 0 (snd p2) ->
                     Dp p1 = Dp p2 in
  Z.min (0 + 1) (4 + 1) < Z.of_nat 4 /\
  0 + 1 < Z.of_nat 4 /\
  HybridDualPrfAssumptions kdf 4%nat AdmOut AdmPair mr mrd xr xrd ui 0 4 1 1 /\
  PureMlKemAssumptions kdf 4%nat AdmOut AdmOut mr mrd ui 0 1.
Proof.
  intros s_a s_b kdf mr mrd xr xrd ui AdmOut AdmPair.
  split; [simpl; lia | split; [simpl; lia | split]].
  - constructor; try reflexivity; try (simpl; lia).
    + intros D HAdmD p1 p2 Hempty H1 H2.
      apply HAdmD.
      unfold hybrid_derived_secret, combine_x25519_mlkem768, kdf. simpl.
      destruct p1 as [m1 x1], p2 as [m2 x2]. simpl in *.
      destruct m1 as [| a1 r1], m2 as [| a2 r2]; simpl in *;
        try discriminate Hempty; [exact H2 | exact H1].
    + intros D_pair _.
      unfold dist_adv, mr, mrd, xr. simpl. lia.
    + intros D _.
      exact (hd0_kdf_witness_dist D).
    + intros D_pair _.
      unfold dist_adv, mr, xr, xrd. simpl.
      pose proof (filter_length_le _ D_pair (combine [s_a; s_a; s_a; s_a] [s_a; s_a; s_a; s_a])) as H1.
      pose proof (filter_length_le _ D_pair (combine [s_a; s_a; s_a; s_a] [s_b; s_b; s_b; s_b])) as H2.
      simpl in H1, H2. lia.
    + intros D _.
      exact (hd0_kdf_witness_dist D).
  - constructor; try reflexivity; try (simpl; lia).
    + intros D HAdmD m1 m2 H1.
      apply HAdmD.
      unfold pure_mlkem_derived_secret, kdf. simpl. exact H1.
    + intros D_kem _.
      unfold dist_adv, mr, mrd. simpl. lia.
    + intros D _.
      exact (hd0_kdf_witness_dist D).
Qed.

(** 5. Explicit per-group, per-suite, and per-profile policy matrix
       matching src/Policy/Policy.clef:269-287,383-401 and src/Tls13/Tls13.clef:65-100 *)

Definition group_admitted (p : SecurityProfile) (g : Z) : bool :=
  match p with
  | ProfileDefaultPq =>
      Z.eqb g group_x25519_mlkem768 || Z.eqb g group_mlkem768 || Z.eqb g group_mlkem1024
  | ProfileNistGeneralInterop =>
      Z.eqb g group_x25519_mlkem768 || Z.eqb g group_mlkem768 || Z.eqb g group_mlkem1024
  | ProfilePurePq =>
      Z.eqb g group_mlkem768 || Z.eqb g group_mlkem1024
  | ProfilePqStrict =>
      Z.eqb g group_mlkem768 || Z.eqb g group_mlkem1024
  | ProfileCnsa20 =>
      Z.eqb g group_mlkem1024
  end.

Definition suite_admitted (p : SecurityProfile) (allow_aes128 : bool) (s : Z) : bool :=
  match p with
  | ProfileCnsa20 => Z.eqb s 4866
  | ProfilePurePq => Z.eqb s 4866 || Z.eqb s 4867
  | ProfilePqStrict => Z.eqb s 4866 || Z.eqb s 4867
  | ProfileDefaultPq => Z.eqb s 4866 || Z.eqb s 4867 || (allow_aes128 && Z.eqb s 4865)
  | ProfileNistGeneralInterop => Z.eqb s 4866 || Z.eqb s 4867 || (allow_aes128 && Z.eqb s 4865)
  end.

Definition is_retired_legacy_suite (s : Z) : bool :=
  ((1 <=? s) && (s <=? 255))
  || ((49153 <=? s) && (s <=? 49407))
  || ((52392 <=? s) && (s <=? 52394)).

Theorem pure_mlkem_policy_and_lengths :
  client_share_len group_x25519_mlkem768 = 1216 /\
  server_share_len group_x25519_mlkem768 = 1120 /\
  shared_secret_len group_x25519_mlkem768 = 64 /\
  client_share_len group_mlkem768 = 1184 /\
  server_share_len group_mlkem768 = 1088 /\
  shared_secret_len group_mlkem768 = 32 /\
  client_share_len group_mlkem1024 = 1568 /\
  server_share_len group_mlkem1024 = 1568 /\
  shared_secret_len group_mlkem1024 = 32 /\
  group_admitted ProfileDefaultPq group_x25519_mlkem768 = true /\
  group_admitted ProfilePurePq group_x25519_mlkem768 = false /\
  group_admitted ProfilePqStrict group_x25519_mlkem768 = false /\
  group_admitted ProfileCnsa20 group_x25519_mlkem768 = false /\
  group_admitted ProfileCnsa20 group_mlkem768 = false /\
  group_admitted ProfileCnsa20 group_mlkem1024 = true.
Proof.
  repeat split; reflexivity.
Qed.

Theorem retired_groups_unconditionally_rejected :
  forall p : SecurityProfile,
    group_admitted p group_secp256r1 = false /\
    group_admitted p group_secp384r1 = false /\
    group_admitted p group_secp521r1 = false /\
    group_admitted p group_x25519 = false /\
    group_admitted p group_x448 = false /\
    group_admitted p group_ffdhe2048 = false /\
    group_admitted p group_ffdhe8192 = false /\
    group_admitted p group_mlkem512 = false /\
    group_admitted p group_secp256r1_mlkem768 = false /\
    group_admitted p group_secp384r1_mlkem1024 = false.
Proof.
  intros p. destruct p; repeat split; reflexivity.
Qed.

(** 6. CertificateVerify context separation, wire-bound distinct transcript snapshots,
       and TLS 1.3 downgrade resistance *)

Definition build_cert_verify_input (is_server : bool) (tr_hash : list Z) : list Z :=
  repeat 32 64%nat
  ++ (if is_server then server_cert_verify_ctx else client_cert_verify_ctx)
  ++ [ 0 ]
  ++ tr_hash.

Theorem cert_verify_server_client_context_disjoint :
  length server_cert_verify_ctx = 33%nat /\
  length client_cert_verify_ctx = 33%nat /\
  server_cert_verify_ctx <> client_cert_verify_ctx /\
  (forall h1 h2 : list Z, build_cert_verify_input true h1 <> build_cert_verify_input false h2).
Proof.
  repeat split; try reflexivity; try discriminate.
Qed.

Definition has_downgrade_sentinel (rand32 : list Z) : bool :=
  Nat.eqb (length rand32) 32%nat
  && (let tail7 := firstn 7 (skipn 24 rand32) in
      let last1 := nth 31 rand32 255 in
      let eq_pfx := forallb (fun p => Z.eqb (fst p) (snd p)) (combine tail7 downgrade_prefix) in
      eq_pfx && (Z.eqb last1 1 || Z.eqb last1 0)).

Fixpoint list_Z_eqb_cd (xs ys : list Z) : bool :=
  match xs, ys with
  | [], [] => true
  | x :: xr, y :: yr => Z.eqb x y && list_Z_eqb_cd xr yr
  | _, _ => false
  end.

Lemma list_Z_eqb_cd_eq :
  forall xs ys : list Z,
    list_Z_eqb_cd xs ys = true <-> xs = ys.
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

(* Exact RFC 8446 §4.4.3 / src/Tls13/HandshakeCodec.clef:3100-3139 wire framing:
   msg_type (15, 1B) || body_len (4 + sl, 3B BE) || scheme (2B BE) || sig_len (sl, 2B BE) || sig. *)
Definition encode_cert_verify_msg (alg : Z) (sig : list Z) : list Z :=
  let sl := Z.of_nat (length sig) in
  let body_len := 4 + sl in
  [ 15;
    (body_len / 65536) mod 256;
    (body_len / 256) mod 256;
    body_len mod 256;
    (alg / 256) mod 256;
    alg mod 256;
    (sl / 256) mod 256;
    sl mod 256 ] ++ sig.

Record ServerHelloParams : Type := {
  sh_supported_version : Z;
  sh_random32 : list Z;
  sh_group : Z;
  sh_suite : Z
}.

(* Distinct transcript snapshots matching src/Tls13/Handshake.clef:3050-3058,3091-3099:
   CertificateVerify hashes CH..Cert (tcp); Finished hashes CH..CertVerify (tr). *)
Record TranscriptCertPrefix : Type := {
  tcp_sh : ServerHelloParams;
  tcp_ee_cert_bytes : list Z
}.

Record HandshakeTranscript : Type := {
  tr_sh : ServerHelloParams;
  tr_ee_cert_bytes : list Z;
  tr_cv_alg : Z;
  tr_cv_sig : list Z;
  tr_cert_verify_bytes : list Z
}.

Definition tr_cert_prefix (tr : HandshakeTranscript) : TranscriptCertPrefix :=
  {| tcp_sh := tr.(tr_sh); tcp_ee_cert_bytes := tr.(tr_ee_cert_bytes) |}.

Definition accept_server_hello (p : SecurityProfile) (allow_aes128 : bool) (sh : ServerHelloParams) : bool :=
  Z.eqb sh.(sh_supported_version) tls_version_13
  && negb (has_downgrade_sentinel sh.(sh_random32))
  && group_admitted p sh.(sh_group)
  && suite_admitted p allow_aes128 sh.(sh_suite)
  && negb (is_retired_legacy_suite sh.(sh_suite)).

Definition accept_authenticated_transcript
  (p : SecurityProfile) (allow_aes128 : bool)
  (hash_tr_cert : TranscriptCertPrefix -> list Z)
  (hash_tr_cv : HandshakeTranscript -> list Z)
  (verify_pq : Z -> list Z -> list Z -> list Z -> bool)
  (verify_fin : list Z -> list Z -> bool)
  (pk : list Z) (tr : HandshakeTranscript) (fin_tag : list Z) : bool :=
  accept_server_hello p allow_aes128 tr.(tr_sh)
  && list_Z_eqb_cd tr.(tr_cert_verify_bytes) (encode_cert_verify_msg tr.(tr_cv_alg) tr.(tr_cv_sig))
  && verify_pq tr.(tr_cv_alg) pk (build_cert_verify_input true (hash_tr_cert (tr_cert_prefix tr))) tr.(tr_cv_sig)
  && verify_fin (hash_tr_cv tr) fin_tag.

Definition rand_clean : list Z := repeat 1 32%nat.
Definition rand_dg12 : list Z := repeat 1 24%nat ++ downgrade_prefix ++ [ 1 ].
Definition rand_dg11 : list Z := repeat 1 24%nat ++ downgrade_prefix ++ [ 0 ].

Theorem downgrade_sentinel_and_legacy_version_rejected :
  forall (p : SecurityProfile) (allow_aes128 : bool) (sh : ServerHelloParams),
    suite_admitted ProfileCnsa20 true 4865 = false /\
    suite_admitted ProfileCnsa20 true 4867 = false /\
    suite_admitted ProfilePurePq true 4865 = false /\
    suite_admitted ProfilePqStrict true 4865 = false /\
    suite_admitted ProfileDefaultPq false 4865 = false /\
    suite_admitted ProfileDefaultPq true 4865 = true /\
    accept_server_hello ProfileDefaultPq false
      {| sh_supported_version := tls_version_12;
         sh_random32 := rand_clean;
         sh_group := group_x25519_mlkem768;
         sh_suite := 4866 |} = false /\
    (sh.(sh_supported_version) = tls_version_12 -> accept_server_hello p allow_aes128 sh = false) /\
    (sh.(sh_supported_version) = tls_version_11 -> accept_server_hello p allow_aes128 sh = false) /\
    (sh.(sh_supported_version) = tls_version_10 -> accept_server_hello p allow_aes128 sh = false) /\
    (sh.(sh_supported_version) <> tls_version_13 -> accept_server_hello p allow_aes128 sh = false) /\
    (has_downgrade_sentinel sh.(sh_random32) = true -> accept_server_hello p allow_aes128 sh = false) /\
    (group_admitted p sh.(sh_group) = false -> accept_server_hello p allow_aes128 sh = false) /\
    (suite_admitted p allow_aes128 sh.(sh_suite) = false -> accept_server_hello p allow_aes128 sh = false) /\
    (is_retired_legacy_suite sh.(sh_suite) = true -> accept_server_hello p allow_aes128 sh = false).
Proof.
  intros p allow_aes128 sh.
  split; [reflexivity |].
  split; [reflexivity |].
  split; [reflexivity |].
  split; [reflexivity |].
  split; [reflexivity |].
  split; [reflexivity |].
  split; [reflexivity |].
  unfold accept_server_hello.
  split; [intros H; rewrite H; reflexivity |].
  split; [intros H; rewrite H; reflexivity |].
  split; [intros H; rewrite H; reflexivity |].
  split; [intros H; assert (Z.eqb sh.(sh_supported_version) tls_version_13 = false) by (apply Z.eqb_neq; exact H); rewrite H0; reflexivity |].
  split; [intros H; rewrite H; simpl; repeat rewrite andb_false_r; reflexivity |].
  split; [intros H; rewrite H; repeat rewrite andb_false_r; reflexivity |].
  split; [intros H; rewrite H; repeat rewrite andb_false_r; reflexivity |].
  intros H; rewrite H; simpl; rewrite andb_false_r; reflexivity.
Qed.

Theorem downgraded_or_classical_transcript_rejected :
  forall p allow_aes128 hash_tr_cert hash_tr_cv verify_pq verify_fin pk tr fin_tag,
    (tr.(tr_sh).(sh_supported_version) <> tls_version_13 \/
     has_downgrade_sentinel tr.(tr_sh).(sh_random32) = true \/
     group_admitted p tr.(tr_sh).(sh_group) = false \/
     suite_admitted p allow_aes128 tr.(tr_sh).(sh_suite) = false \/
     is_retired_legacy_suite tr.(tr_sh).(sh_suite) = true \/
     tr.(tr_cert_verify_bytes) <> encode_cert_verify_msg tr.(tr_cv_alg) tr.(tr_cv_sig) \/
     verify_pq tr.(tr_cv_alg) pk (build_cert_verify_input true (hash_tr_cert (tr_cert_prefix tr))) tr.(tr_cv_sig) = false \/
     verify_fin (hash_tr_cv tr) fin_tag = false) ->
    accept_authenticated_transcript p allow_aes128 hash_tr_cert hash_tr_cv verify_pq verify_fin pk tr fin_tag = false.
Proof.
  intros p allow_aes128 hcert hcv vpq vfin pk tr fin_tag Hbad.
  unfold accept_authenticated_transcript.
  destruct Hbad as [Hver | [Hdg | [Hgrp | [Hsuite | [Hret | [Hcvb | [Hsig | Hfin]]]]]]].
  - assert (Hsh : accept_server_hello p allow_aes128 tr.(tr_sh) = false)
      by (unfold accept_server_hello; rewrite (proj2 (Z.eqb_neq _ _) Hver); reflexivity).
    rewrite Hsh. reflexivity.
  - assert (Hsh : accept_server_hello p allow_aes128 tr.(tr_sh) = false)
      by (unfold accept_server_hello; rewrite Hdg; simpl; repeat rewrite andb_false_r; reflexivity).
    rewrite Hsh. reflexivity.
  - assert (Hsh : accept_server_hello p allow_aes128 tr.(tr_sh) = false)
      by (unfold accept_server_hello; rewrite Hgrp; repeat rewrite andb_false_r; reflexivity).
    rewrite Hsh. reflexivity.
  - assert (Hsh : accept_server_hello p allow_aes128 tr.(tr_sh) = false)
      by (unfold accept_server_hello; rewrite Hsuite; repeat rewrite andb_false_r; reflexivity).
    rewrite Hsh. reflexivity.
  - assert (Hsh : accept_server_hello p allow_aes128 tr.(tr_sh) = false)
      by (unfold accept_server_hello; rewrite Hret; simpl; rewrite andb_false_r; reflexivity).
    rewrite Hsh. reflexivity.
  - destruct (list_Z_eqb_cd tr.(tr_cert_verify_bytes) (encode_cert_verify_msg tr.(tr_cv_alg) tr.(tr_cv_sig))) eqn:Ecv.
    + apply list_Z_eqb_cd_eq in Ecv. exfalso. exact (Hcvb Ecv).
    + simpl. repeat rewrite andb_false_r. reflexivity.
  - rewrite Hsig. repeat rewrite andb_false_r. reflexivity.
  - rewrite Hfin. rewrite andb_false_r. reflexivity.
Qed.

Record TranscriptAuthHypotheses
  (hash_tr_cert : TranscriptCertPrefix -> list Z)
  (hash_tr_cv : HandshakeTranscript -> list Z)
  (verify_pq : Z -> list Z -> list Z -> list Z -> bool)
  (verify_fin : list Z -> list Z -> bool)
  (signed_by_server : Z -> list Z -> TranscriptCertPrefix -> Prop)
  (mac_bound_to_server : HandshakeTranscript -> Prop) : Prop := {
  tr_cert_hash_inj : forall t1 t2, hash_tr_cert t1 = hash_tr_cert t2 -> t1 = t2;
  tr_cv_hash_inj : forall t1 t2, hash_tr_cv t1 = hash_tr_cv t2 -> t1 = t2;
  tr_snapshot_separated :
    forall tr, tr.(tr_cert_verify_bytes) <> [] -> hash_tr_cert (tr_cert_prefix tr) <> hash_tr_cv tr;
  pq_sig_euf_cma :
    forall alg pk tcp sig,
      verify_pq alg pk (build_cert_verify_input true (hash_tr_cert tcp)) sig = true ->
      signed_by_server alg pk tcp;
  finished_mac_sound :
    forall tr tag,
      verify_fin (hash_tr_cv tr) tag = true ->
      mac_bound_to_server tr
}.

Theorem no_downgraded_or_classical_transcript_accepted :
  forall p allow_aes128 hash_tr_cert hash_tr_cv verify_pq verify_fin signed_by_server mac_bound_to_server,
    TranscriptAuthHypotheses hash_tr_cert hash_tr_cv verify_pq verify_fin signed_by_server mac_bound_to_server ->
    forall pk tr fin_tag,
      accept_authenticated_transcript p allow_aes128 hash_tr_cert hash_tr_cv verify_pq verify_fin pk tr fin_tag = true ->
      tr.(tr_sh).(sh_supported_version) = tls_version_13 /\
      has_downgrade_sentinel tr.(tr_sh).(sh_random32) = false /\
      group_admitted p tr.(tr_sh).(sh_group) = true /\
      suite_admitted p allow_aes128 tr.(tr_sh).(sh_suite) = true /\
      is_retired_legacy_suite tr.(tr_sh).(sh_suite) = false /\
      tr.(tr_cert_verify_bytes) = encode_cert_verify_msg tr.(tr_cv_alg) tr.(tr_cv_sig) /\
      hash_tr_cert (tr_cert_prefix tr) <> hash_tr_cv tr /\
      signed_by_server tr.(tr_cv_alg) pk (tr_cert_prefix tr) /\
      mac_bound_to_server tr.
Proof.
  intros p allow_aes128 hcert hcv vpq vfin sbs mbs Hauth pk tr fin_tag Hacc.
  unfold accept_authenticated_transcript in Hacc.
  repeat rewrite Bool.andb_true_iff in Hacc.
  destruct Hacc as [[[Hsh Hcvb] Hsig] Hfin].
  apply list_Z_eqb_cd_eq in Hcvb.
  assert (Hcvnn : tr.(tr_cert_verify_bytes) <> []).
  { rewrite Hcvb. unfold encode_cert_verify_msg. discriminate. }
  unfold accept_server_hello in Hsh.
  repeat rewrite Bool.andb_true_iff in Hsh.
  destruct Hsh as [[[[Hver Hdg] Hgrp] Hsuite] Hnret].
  apply Z.eqb_eq in Hver.
  apply Bool.negb_true_iff in Hdg.
  apply Bool.negb_true_iff in Hnret.
  repeat split; try assumption.
  - exact (tr_snapshot_separated _ _ _ _ _ _ Hauth tr Hcvnn).
  - exact (pq_sig_euf_cma _ _ _ _ _ _ Hauth tr.(tr_cv_alg) pk (tr_cert_prefix tr) tr.(tr_cv_sig) Hsig).
  - exact (finished_mac_sound _ _ _ _ _ _ Hauth tr fin_tag Hfin).
Qed.

(* Jointly satisfiable injective witness for TranscriptAuthHypotheses + RFC 8446 §4.4.3 framing *)
Definition enc_len_prefixed (xs : list Z) : list Z :=
  Z.of_nat (length xs) :: xs.

Lemma enc_len_prefixed_inj :
  forall (a1 a2 r1 r2 : list Z),
    enc_len_prefixed a1 ++ r1 = enc_len_prefixed a2 ++ r2 ->
    a1 = a2 /\ r1 = r2.
Proof.
  intros a1 a2 r1 r2 Heq.
  unfold enc_len_prefixed in Heq.
  simpl in Heq.
  injection Heq as Hlen Hrest.
  apply Nat2Z.inj in Hlen.
  exact (app_len_split_nat Z a1 a2 r1 r2 Hlen Hrest).
Qed.

Definition wit_hash_tr_cert (tcp : TranscriptCertPrefix) : list Z :=
  [ 1; tcp.(tcp_sh).(sh_supported_version); tcp.(tcp_sh).(sh_group); tcp.(tcp_sh).(sh_suite) ]
  ++ enc_len_prefixed tcp.(tcp_sh).(sh_random32)
  ++ enc_len_prefixed tcp.(tcp_ee_cert_bytes).

Definition wit_hash_tr_cv (tr : HandshakeTranscript) : list Z :=
  [ 2; tr.(tr_sh).(sh_supported_version); tr.(tr_sh).(sh_group); tr.(tr_sh).(sh_suite); tr.(tr_cv_alg) ]
  ++ enc_len_prefixed tr.(tr_sh).(sh_random32)
  ++ enc_len_prefixed tr.(tr_ee_cert_bytes)
  ++ enc_len_prefixed tr.(tr_cv_sig)
  ++ enc_len_prefixed tr.(tr_cert_verify_bytes).

Theorem transcript_auth_hypotheses_non_vacuous :
  let sh_pq := {| sh_supported_version := tls_version_13;
                  sh_random32 := rand_clean;
                  sh_group := group_x25519_mlkem768;
                  sh_suite := 4866 |} in
  let tr_ok := {| tr_sh := sh_pq;
                  tr_ee_cert_bytes := [ 1; 2 ];
                  tr_cv_alg := 2309; (* ML-DSA-65, 0x0905 *)
                  tr_cv_sig := [ 9; 8 ];
                  tr_cert_verify_bytes := encode_cert_verify_msg 2309 [ 9; 8 ] |} in
  let wit_vpq := fun (alg : Z) (pk msg sig : list Z) =>
                   Z.eqb alg 2309 && list_Z_eqb_cd pk [ 7 ]
                   && list_Z_eqb_cd msg (build_cert_verify_input true (wit_hash_tr_cert (tr_cert_prefix tr_ok)))
                   && list_Z_eqb_cd sig [ 9; 8 ] in
  let wit_vfin := fun (h tag : list Z) =>
                    list_Z_eqb_cd h (wit_hash_tr_cv tr_ok) && list_Z_eqb_cd tag [ 42 ] in
  let wit_signed := fun (alg : Z) (pk : list Z) (tcp : TranscriptCertPrefix) =>
                      exists sig, wit_vpq alg pk (build_cert_verify_input true (wit_hash_tr_cert tcp)) sig = true in
  let wit_mac := fun (tr : HandshakeTranscript) =>
                   exists tag, wit_vfin (wit_hash_tr_cv tr) tag = true in
  TranscriptAuthHypotheses wit_hash_tr_cert wit_hash_tr_cv wit_vpq wit_vfin wit_signed wit_mac /\
  length (encode_cert_verify_msg 2309 [ 9; 8 ]) = 10%nat /\
  accept_authenticated_transcript ProfileDefaultPq false wit_hash_tr_cert wit_hash_tr_cv wit_vpq wit_vfin [ 7 ] tr_ok [ 42 ] = true.
Proof.
  intros sh_pq tr_ok wit_vpq wit_vfin wit_signed wit_mac.
  split.
  - constructor.
    + intros [ [v1 r1 g1 s1] c1 ] [ [v2 r2 g2 s2] c2 ] Heq.
      unfold wit_hash_tr_cert, enc_len_prefixed in Heq.
      cbn [tcp_sh tcp_ee_cert_bytes sh_supported_version sh_random32 sh_group sh_suite app] in Heq.
      injection Heq as Hv Hg Hs Hlr Hrest1.
      apply Nat2Z.inj in Hlr.
      destruct (app_len_split_nat Z r1 r2 _ _ Hlr Hrest1) as [Hr Hrest2].
      simpl in Hrest2. injection Hrest2 as _ Hc.
      subst; reflexivity.
    + intros [ [v1 r1 g1 s1] c1 a1 sg1 cv1 ] [ [v2 r2 g2 s2] c2 a2 sg2 cv2 ] Heq.
      unfold wit_hash_tr_cv, enc_len_prefixed in Heq.
      cbn [tr_sh tr_ee_cert_bytes tr_cv_alg tr_cv_sig tr_cert_verify_bytes sh_supported_version sh_random32 sh_group sh_suite app] in Heq.
      injection Heq as Hv Hg Hs Ha Hlr Hrest1.
      apply Nat2Z.inj in Hlr.
      destruct (app_len_split_nat Z r1 r2 _ _ Hlr Hrest1) as [Hr Hrest2].
      simpl in Hrest2. injection Hrest2 as Hlc Hrest3.
      apply Nat2Z.inj in Hlc.
      destruct (app_len_split_nat Z c1 c2 _ _ Hlc Hrest3) as [Hc Hrest4].
      simpl in Hrest4. injection Hrest4 as Hlsg Hrest5.
      apply Nat2Z.inj in Hlsg.
      destruct (app_len_split_nat Z sg1 sg2 _ _ Hlsg Hrest5) as [Hsg Hrest6].
      simpl in Hrest6. injection Hrest6 as _ Hcv.
      subst; reflexivity.
    + intros tr _ Heq.
      unfold wit_hash_tr_cert, wit_hash_tr_cv in Heq. simpl in Heq.
      discriminate Heq.
    + intros alg pk tcp sig Hver. exists sig. exact Hver.
    + intros tr tag Hver. exists tag. exact Hver.
  - split; reflexivity.
Qed.

Theorem server_hello_accept_and_downgrade_non_vacuous :
  let sh_pq := {| sh_supported_version := tls_version_13;
                  sh_random32 := rand_clean;
                  sh_group := group_x25519_mlkem768;
                  sh_suite := 4866 |} in
  let sh_cnsa := {| sh_supported_version := tls_version_13;
                    sh_random32 := rand_clean;
                    sh_group := group_mlkem1024;
                    sh_suite := 4866 |} in
  let tr_ok := {| tr_sh := sh_pq;
                  tr_ee_cert_bytes := [ 1; 2 ];
                  tr_cv_alg := 2309; (* ML-DSA-65, 0x0905 *)
                  tr_cv_sig := [ 9; 8 ];
                  tr_cert_verify_bytes := encode_cert_verify_msg 2309 [ 9; 8 ] |} in
  let tr_tampered := {| tr_sh := sh_pq;
                        tr_ee_cert_bytes := [ 1; 2 ];
                        tr_cv_alg := 2309;
                        tr_cv_sig := [ 9; 8 ];
                        tr_cert_verify_bytes := encode_cert_verify_msg 2309 [ 9; 7 ] |} in
  let tr_bad_alg := {| tr_sh := sh_pq;
                       tr_ee_cert_bytes := [ 1; 2 ];
                       tr_cv_alg := 2308; (* ML-DSA-44 mismatch *)
                       tr_cv_sig := [ 9; 8 ];
                       tr_cert_verify_bytes := encode_cert_verify_msg 2308 [ 9; 8 ] |} in
  let tr_tls12 := {| tr_sh := {| sh_supported_version := tls_version_12;
                                 sh_random32 := rand_clean;
                                 sh_group := group_x25519_mlkem768;
                                 sh_suite := 4866 |};
                     tr_ee_cert_bytes := [ 1; 2 ];
                     tr_cv_alg := 2309;
                     tr_cv_sig := [ 9; 8 ];
                     tr_cert_verify_bytes := encode_cert_verify_msg 2309 [ 9; 8 ] |} in
  let wit_vpq := fun (alg : Z) (pk msg sig : list Z) =>
                   Z.eqb alg 2309 && list_Z_eqb_cd pk [ 7 ]
                   && list_Z_eqb_cd msg (build_cert_verify_input true (wit_hash_tr_cert (tr_cert_prefix tr_ok)))
                   && list_Z_eqb_cd sig [ 9; 8 ] in
  let wit_vfin := fun (h tag : list Z) =>
                    list_Z_eqb_cd h (wit_hash_tr_cv tr_ok) && list_Z_eqb_cd tag [ 42 ] in
  has_downgrade_sentinel rand_clean = false /\
  has_downgrade_sentinel rand_dg12 = true /\
  has_downgrade_sentinel rand_dg11 = true /\
  encode_cert_verify_msg 2309 [ 9; 8 ] = [ 15; 0; 0; 6; 9; 5; 0; 2; 9; 8 ] /\
  accept_server_hello ProfileDefaultPq false sh_pq = true /\
  accept_server_hello ProfileCnsa20 false sh_cnsa = true /\
  accept_server_hello ProfileCnsa20 true
    {| sh_supported_version := tls_version_13; sh_random32 := rand_clean; sh_group := group_mlkem1024; sh_suite := 4865 |} = false /\
  accept_server_hello ProfileCnsa20 true
    {| sh_supported_version := tls_version_13; sh_random32 := rand_clean; sh_group := group_mlkem1024; sh_suite := 4867 |} = false /\
  accept_server_hello ProfilePurePq true
    {| sh_supported_version := tls_version_13; sh_random32 := rand_clean; sh_group := group_mlkem1024; sh_suite := 4865 |} = false /\
  accept_server_hello ProfilePqStrict true
    {| sh_supported_version := tls_version_13; sh_random32 := rand_clean; sh_group := group_mlkem1024; sh_suite := 4865 |} = false /\
  accept_server_hello ProfileDefaultPq false
    {| sh_supported_version := tls_version_13; sh_random32 := rand_clean; sh_group := group_x25519_mlkem768; sh_suite := 4865 |} = false /\
  accept_server_hello ProfileDefaultPq true
    {| sh_supported_version := tls_version_13; sh_random32 := rand_clean; sh_group := group_x25519_mlkem768; sh_suite := 4865 |} = true /\
  accept_server_hello ProfileDefaultPq false
    {| sh_supported_version := tls_version_13; sh_random32 := rand_dg12; sh_group := group_x25519_mlkem768; sh_suite := 4866 |} = false /\
  accept_server_hello ProfileDefaultPq false
    {| sh_supported_version := tls_version_13; sh_random32 := rand_dg11; sh_group := group_x25519_mlkem768; sh_suite := 4866 |} = false /\
  accept_authenticated_transcript ProfileDefaultPq false wit_hash_tr_cert wit_hash_tr_cv wit_vpq wit_vfin [ 7 ] tr_ok [ 42 ] = true /\
  accept_authenticated_transcript ProfileDefaultPq false wit_hash_tr_cert wit_hash_tr_cv wit_vpq wit_vfin [ 7 ] tr_tampered [ 42 ] = false /\
  accept_authenticated_transcript ProfileDefaultPq false wit_hash_tr_cert wit_hash_tr_cv wit_vpq wit_vfin [ 7 ] tr_bad_alg [ 42 ] = false /\
  accept_authenticated_transcript ProfileDefaultPq false wit_hash_tr_cert wit_hash_tr_cv wit_vpq wit_vfin [ 7 ] tr_tls12 [ 42 ] = false.
Proof.
  repeat split; reflexivity.
Qed.
