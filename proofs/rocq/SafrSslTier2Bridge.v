(** SafrSSL M6 Tier 2 -> Tier 4 Zero-Axiom Rocq Lemma Bridge (SafrSSL#17).
    Mirrors the exact Tier 1/2 obligations discharged in Clef ProofKernel:
      - src/Asn1/Asn1.clef         (derTlvEndChecked, appendChunk, stepLifecycleRetired)
      - src/Tls13/RecordLayer.clef (nextSeqHi, nextSeqLo, cipherSuiteKeyLength, framing)
      - src/Policy/Policy.clef     (symmetricKeyBytesOf, strict-profile Tier Amber block)
      - src/CAbi/CAbi.clef         (packHandle, packSlotWord, nextFreeSlotWord, retireHandle)
    Directly consumable by Tier 4 TLS 1.3 key-schedule / nonce-uniqueness / downgrade proofs (#18).
    Zero Axioms, zero Admitted, verified with rocq compile, rocq chk, and Print Assumptions. *)

From Stdlib Require Import ZArith Bool Lia.
Open Scope Z_scope.

(** 1. Canonical DER TLV length non-overlap and strict cursor advance *)

Definition der_tlv_val_start (pos header_bytes len_bytes : Z) : Z :=
  pos + header_bytes + len_bytes.

Definition der_tlv_end (pos header_bytes len_bytes val_len : Z) : Z :=
  der_tlv_val_start pos header_bytes len_bytes + val_len.

Theorem der_tlv_non_overlap :
  forall pos header_bytes len_bytes val_len lim : Z,
    0 <= pos ->
    header_bytes >= 1 ->
    len_bytes >= 1 ->
    0 <= val_len ->
    pos + header_bytes + len_bytes + val_len <= lim ->
    let val_start := der_tlv_val_start pos header_bytes len_bytes in
    let end_off := der_tlv_end pos header_bytes len_bytes val_len in
    end_off = val_start + val_len /\
    pos < val_start /\
    val_start <= end_off /\
    (val_len > 0 -> val_start < end_off) /\
    end_off <= lim /\
    pos < end_off.
Proof.
  intros pos header_bytes len_bytes val_len lim Hpos Hh Hl Hv Hlim.
  unfold der_tlv_end, der_tlv_val_start.
  lia.
Qed.

Theorem der_tlv_adjacent_disjoint :
  forall pos1 h1 l1 v1 h2 l2 v2 lim : Z,
    0 <= pos1 ->
    h1 >= 1 -> l1 >= 1 -> 0 <= v1 ->
    h2 >= 1 -> l2 >= 1 -> 0 <= v2 ->
    let pos2 := der_tlv_end pos1 h1 l1 v1 in
    der_tlv_end pos2 h2 l2 v2 <= lim ->
    pos1 < pos2 /\
    pos2 < der_tlv_val_start pos2 h2 l2 /\
    der_tlv_end pos2 h2 l2 v2 <= lim.
Proof.
  intros pos1 h1 l1 v1 h2 l2 v2 lim Hp1 Hh1 Hl1 Hv1 Hh2 Hl2 Hv2 pos2 Hlim2.
  assert (Hlim1 : pos1 + h1 + l1 + v1 <= lim) by
    (unfold pos2, der_tlv_end, der_tlv_val_start in *; lia).
  pose proof (der_tlv_non_overlap pos1 h1 l1 v1 lim Hp1 Hh1 Hl1 Hv1 Hlim1)
    as [_ [_ [_ [_ [_ Hlt1]]]]].
  assert (Hlim2' : pos2 + h2 + l2 + v2 <= lim) by
    (unfold der_tlv_end, der_tlv_val_start in *; lia).
  pose proof (der_tlv_non_overlap pos2 h2 l2 v2 lim ltac:(lia) Hh2 Hl2 Hv2 Hlim2')
    as [_ [Hlt2 [_ [_ [Hend2 _]]]]].
  split.
  - exact Hlt1.
  - split.
    + exact Hlt2.
    + exact Hend2.
Qed.

(** 2. Streaming decoder append invariant and permanent terminal-error retirement *)

Theorem streaming_framer_append_invariant :
  forall u k C : Z,
    0 <= u <= C ->
    0 <= k <= C - u ->
    0 <= u + k <= C /\
    u <= u + k.
Proof.
  intros u k C Hu Hk.
  lia.
Qed.

Inductive LifecycleState : Type :=
  | StateActive
  | StateComplete
  | StateRetired.

(* Exact src/Asn1/Asn1.clef literals: STATE_ACTIVE = 1, STATE_RETIRED = 2, STATE_COMPLETE = 3 *)
Definition lifecycle_code (s : LifecycleState) : Z :=
  match s with
  | StateActive => 1
  | StateRetired => 2
  | StateComplete => 3
  end.

Definition step_lifecycle (cur : LifecycleState) (terminal_err : bool) (done : bool) : LifecycleState :=
  match cur with
  | StateRetired => StateRetired
  | StateComplete => if terminal_err then StateRetired else StateComplete
  | StateActive =>
      if terminal_err then StateRetired
      else if done then StateComplete
      else StateActive
  end.

Theorem framer_terminal_error_retires_permanently :
  forall (s : LifecycleState) (done1 err2 done2 : bool),
    step_lifecycle (step_lifecycle s true done1) err2 done2 = StateRetired.
Proof.
  intros s done1 err2 done2.
  destruct s; simpl; reflexivity.
Qed.

Theorem framer_retired_is_absorbing :
  forall (err done : bool),
    step_lifecycle StateRetired err done = StateRetired.
Proof.
  intros err done. reflexivity.
Qed.

Theorem framer_retired_code_exact :
  forall (s : LifecycleState) (done1 err2 done2 : bool),
    lifecycle_code (step_lifecycle (step_lifecycle s true done1) err2 done2) = 2.
Proof.
  intros s done1 err2 done2.
  rewrite framer_terminal_error_retires_permanently.
  reflexivity.
Qed.

(** 3. TLS 1.3 64-bit record sequence number non-wrap and strict monotonicity *)

Definition max_seq_word : Z := 4294967295. (* 2^32 - 1 *)
Definition seq64_modulus : Z := 4294967296. (* 2^32 *)
Definition max_seq64 : Z := 18446744073709551615. (* 2^64 - 1 *)

Definition seq64_val (hi lo : Z) : Z :=
  hi * seq64_modulus + lo.

Definition next_seq_hi (hi lo : Z) : Z :=
  if Z.eqb lo max_seq_word then hi + 1 else hi.

Definition next_seq_lo (hi lo : Z) : Z :=
  if Z.eqb lo max_seq_word then 0 else lo + 1.

Theorem tls13_seq64_strict_monotone_no_wrap :
  forall hi lo : Z,
    0 <= hi <= max_seq_word ->
    0 <= lo <= max_seq_word ->
    ~ (hi = max_seq_word /\ lo = max_seq_word) ->
    let nh := next_seq_hi hi lo in
    let nl := next_seq_lo hi lo in
    0 <= nh <= max_seq_word /\
    0 <= nl <= max_seq_word /\
    seq64_val nh nl = seq64_val hi lo + 1 /\
    seq64_val nh nl <= max_seq64.
Proof.
  intros hi lo Hhi Hlo Hnotmax.
  unfold next_seq_hi, next_seq_lo, seq64_val, max_seq_word, seq64_modulus, max_seq64 in *.
  destruct (Z.eqb_spec lo 4294967295) as [Heq | Hneq].
  - subst lo.
    assert (hi < 4294967295) by (destruct (Z.lt_ge_cases hi 4294967295); [assumption | exfalso; apply Hnotmax; split; lia]).
    lia.
  - lia.
Qed.

(** 4. Tier 2 -> Tier 4 bridge: per-epoch AEAD nonce uniqueness from sequence injectivity *)

Theorem tls13_nonce_injective_per_epoch :
  forall iv s1 s2 : Z,
    Z.lxor iv s1 = Z.lxor iv s2 ->
    s1 = s2.
Proof.
  intros iv s1 s2 Hxor.
  assert (H : Z.lxor iv (Z.lxor iv s1) = Z.lxor iv (Z.lxor iv s2)) by (rewrite Hxor; reflexivity).
  rewrite <- Z.lxor_assoc in H.
  rewrite <- Z.lxor_assoc in H.
  rewrite Z.lxor_nilpotent in H.
  repeat rewrite Z.lxor_0_l in H.
  exact H.
Qed.

Theorem tls13_distinct_seq64_yield_distinct_nonces :
  forall iv hi1 lo1 hi2 lo2 : Z,
    0 <= hi1 <= max_seq_word -> 0 <= lo1 <= max_seq_word ->
    0 <= hi2 <= max_seq_word -> 0 <= lo2 <= max_seq_word ->
    seq64_val hi1 lo1 < seq64_val hi2 lo2 ->
    Z.lxor iv (seq64_val hi1 lo1) <> Z.lxor iv (seq64_val hi2 lo2).
Proof.
  intros iv hi1 lo1 hi2 lo2 _ _ _ _ Hlt Heq.
  apply tls13_nonce_injective_per_epoch in Heq.
  lia.
Qed.

(* Composed Tier 2 -> Tier 4 bridge: non-wrap step directly implies distinct consecutive AEAD nonces. *)
Theorem tls13_step_nonce_distinct :
  forall iv hi lo : Z,
    0 <= hi <= max_seq_word ->
    0 <= lo <= max_seq_word ->
    ~ (hi = max_seq_word /\ lo = max_seq_word) ->
    Z.lxor iv (seq64_val hi lo) <>
      Z.lxor iv (seq64_val (next_seq_hi hi lo) (next_seq_lo hi lo)).
Proof.
  intros iv hi lo Hhi Hlo Hnotmax.
  pose proof (tls13_seq64_strict_monotone_no_wrap hi lo Hhi Hlo Hnotmax)
    as [Hnh [Hnl [Hstep _]]].
  apply (tls13_distinct_seq64_yield_distinct_nonces
           iv hi lo (next_seq_hi hi lo) (next_seq_lo hi lo)
           Hhi Hlo Hnh Hnl).
  lia.
Qed.

(** 5. TLS 1.3 record expansion bounds (RFC 8446 §5.2 / §5.4) *)

Theorem tls13_record_expansion_bound :
  forall plain pad : Z,
    0 <= plain <= 16384 ->
    0 <= pad <= 16384 - plain ->
    plain + 1 + pad + 16 <= 16640 /\
    5 + 16640 = 16645.
Proof.
  intros plain pad Hp Hpad.
  lia.
Qed.

(** 6. Fixed 256-bit Tier Green symmetric key widths and strict-profile Tier Amber block *)

Inductive TlsSuite : Type :=
  | SuiteAes256GcmSha384
  | SuiteChaCha20Poly1305Sha256
  | SuiteAes128GcmSha256.

Inductive SecurityProfile : Type :=
  | ProfileDefaultPq
  | ProfilePurePq
  | ProfilePqStrict
  | ProfileCnsa20
  | ProfileNistGeneralInterop.

Definition suite_wire_code (s : TlsSuite) : Z :=
  match s with
  | SuiteAes256GcmSha384 => 4866
  | SuiteChaCha20Poly1305Sha256 => 4867
  | SuiteAes128GcmSha256 => 4865
  end.

Definition profile_code (p : SecurityProfile) : Z :=
  match p with
  | ProfileDefaultPq => 0
  | ProfilePurePq => 1
  | ProfilePqStrict => 2
  | ProfileCnsa20 => 3
  | ProfileNistGeneralInterop => 4
  end.

Definition suite_key_bytes (s : TlsSuite) : Z :=
  match s with
  | SuiteAes256GcmSha384 => 32
  | SuiteChaCha20Poly1305Sha256 => 32
  | SuiteAes128GcmSha256 => 16
  end.

Definition suite_is_tier_green (s : TlsSuite) : bool :=
  match s with
  | SuiteAes256GcmSha384 => true
  | SuiteChaCha20Poly1305Sha256 => true
  | SuiteAes128GcmSha256 => false
  end.

Definition profile_blocks_amber (p : SecurityProfile) : bool :=
  match p with
  | ProfilePurePq => true
  | ProfilePqStrict => true
  | ProfileCnsa20 => true
  | ProfileDefaultPq => false
  | ProfileNistGeneralInterop => false
  end.

Definition suite_admitted (p : SecurityProfile) (s : TlsSuite) (allow_aes128 : bool) : bool :=
  match p, s with
  | ProfileCnsa20, SuiteAes256GcmSha384 => true
  | ProfileCnsa20, _ => false
  | _, SuiteAes256GcmSha384 => true
  | _, SuiteChaCha20Poly1305Sha256 => true
  | _, SuiteAes128GcmSha256 =>
      if profile_blocks_amber p then false else allow_aes128
  end.

Theorem key_width_256_tier_green_policy :
  suite_key_bytes SuiteAes256GcmSha384 = 32 /\
  suite_key_bytes SuiteChaCha20Poly1305Sha256 = 32 /\
  suite_key_bytes SuiteAes128GcmSha256 = 16 /\
  (forall allow : bool, suite_admitted ProfilePurePq SuiteAes128GcmSha256 allow = false) /\
  (forall allow : bool, suite_admitted ProfilePqStrict SuiteAes128GcmSha256 allow = false) /\
  (forall allow : bool, suite_admitted ProfileCnsa20 SuiteAes128GcmSha256 allow = false) /\
  suite_admitted ProfileDefaultPq SuiteAes128GcmSha256 false = false /\
  suite_admitted ProfileNistGeneralInterop SuiteAes128GcmSha256 false = false.
Proof.
  repeat split; intros; reflexivity.
Qed.

Theorem cnsa20_rejects_chacha20_admits_only_aes256 :
  (forall allow : bool, suite_admitted ProfileCnsa20 SuiteAes256GcmSha384 allow = true) /\
  (forall allow : bool, suite_admitted ProfileCnsa20 SuiteChaCha20Poly1305Sha256 allow = false) /\
  (forall allow : bool, suite_admitted ProfileCnsa20 SuiteAes128GcmSha256 allow = false) /\
  (forall s allow, suite_admitted ProfileCnsa20 s allow = true -> s = SuiteAes256GcmSha384).
Proof.
  split.
  - intro allow; reflexivity.
  - split.
    + intro allow; reflexivity.
    + split.
      * intro allow; reflexivity.
      * intros s allow H; destruct s; simpl in H; try discriminate; reflexivity.
Qed.

(** 7. C-ABI canonical 52-bit handle packing bijection and non-wrapping generation *)

Definition cabi_tag_mask : Z := 255.
Definition cabi_slot_mask : Z := 4095.
Definition cabi_gen_mask : Z := 16777215.
Definition cabi_table_mask : Z := 255.

Definition pack_handle (tid slot gen tag : Z) : Z :=
  tid * (2 ^ 44) + gen * (2 ^ 20) + slot * (2 ^ 8) + tag.

Definition unpack_tag (h : Z) : Z := h mod 256.
Definition unpack_slot (h : Z) : Z := (h / 256) mod 4096.
Definition unpack_gen (h : Z) : Z := (h / 1048576) mod 16777216.
Definition unpack_tid (h : Z) : Z := (h / 17592186044416) mod 256.

Theorem cabi_handle_pack_unpack_bijective :
  forall tid slot gen tag : Z,
    1 <= tid <= cabi_table_mask ->
    0 <= slot <= cabi_slot_mask ->
    1 <= gen <= cabi_gen_mask ->
    1 <= tag <= cabi_tag_mask ->
    let h := pack_handle tid slot gen tag in
    h > 0 /\
    unpack_tag h = tag /\
    unpack_slot h = slot /\
    unpack_gen h = gen /\
    unpack_tid h = tid.
Proof.
  intros tid slot gen tag Htid Hslot Hgen Htag.
  unfold pack_handle, unpack_tag, unpack_slot, unpack_gen, unpack_tid,
         cabi_table_mask, cabi_slot_mask, cabi_gen_mask, cabi_tag_mask in *.
  repeat split.
  - lia.
  - replace (tid * 2 ^ 44 + gen * 2 ^ 20 + slot * 2 ^ 8 + tag)
      with (tag + (tid * 68719476736 + gen * 4096 + slot) * 256) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (tid * 2 ^ 44 + gen * 2 ^ 20 + slot * 2 ^ 8 + tag)
      with ((tid * 68719476736 + gen * 4096 + slot) * 256 + tag) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small tag 256) by lia.
    rewrite Z.add_0_r.
    replace (tid * 68719476736 + gen * 4096 + slot)
      with (slot + (tid * 16777216 + gen) * 4096) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (tid * 2 ^ 44 + gen * 2 ^ 20 + slot * 2 ^ 8 + tag)
      with ((tid * 16777216 + gen) * 1048576 + (slot * 256 + tag)) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small (slot * 256 + tag) 1048576) by lia.
    rewrite Z.add_0_r.
    replace (tid * 16777216 + gen) with (gen + tid * 16777216) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (tid * 2 ^ 44 + gen * 2 ^ 20 + slot * 2 ^ 8 + tag)
      with (tid * 17592186044416 + (gen * 1048576 + slot * 256 + tag)) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small (gen * 1048576 + slot * 256 + tag) 17592186044416) by lia.
    rewrite Z.add_0_r.
    apply Z.mod_small; lia.
Qed.

Inductive HandleSlotState : Type :=
  | HFree
  | HActive
  | HRetired
  | HExhausted.

Definition handle_slot_state_code (s : HandleSlotState) : Z :=
  match s with
  | HFree => 0
  | HActive => 1
  | HRetired => 2
  | HExhausted => 3
  end.

Definition pack_slot_word (gen tag : Z) (st : HandleSlotState) : Z :=
  gen * 1024 + tag * 4 + handle_slot_state_code st.

Definition unpack_slot_state (w : Z) : Z := w mod 4.
Definition unpack_slot_tag (w : Z) : Z := (w / 4) mod 256.
Definition unpack_slot_gen (w : Z) : Z := (w / 1024) mod 16777216.

Theorem cabi_slot_word_pack_unpack_bijective :
  forall gen tag : Z, forall st : HandleSlotState,
    0 <= gen <= cabi_gen_mask ->
    0 <= tag <= cabi_tag_mask ->
    let w := pack_slot_word gen tag st in
    unpack_slot_state w = handle_slot_state_code st /\
    unpack_slot_tag w = tag /\
    unpack_slot_gen w = gen.
Proof.
  intros gen tag st Hgen Htag.
  unfold pack_slot_word, unpack_slot_state, unpack_slot_tag, unpack_slot_gen,
         cabi_gen_mask, cabi_tag_mask in *.
  destruct st; simpl; repeat split.
  - replace (gen * 1024 + tag * 4 + 0) with (0 + (gen * 256 + tag) * 4) by lia.
    rewrite Z_mod_plus_full. reflexivity.
  - replace (gen * 1024 + tag * 4 + 0) with ((gen * 256 + tag) * 4 + 0) by lia.
    rewrite Z.div_add_l by lia.
    rewrite Z.div_0_l by lia.
    rewrite Z.add_0_r.
    replace (gen * 256 + tag) with (tag + gen * 256) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 0) with (gen * 1024 + (tag * 4 + 0)) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small (tag * 4 + 0) 1024) by lia.
    rewrite Z.add_0_r. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 1) with (1 + (gen * 256 + tag) * 4) by lia.
    rewrite Z_mod_plus_full. reflexivity.
  - replace (gen * 1024 + tag * 4 + 1) with ((gen * 256 + tag) * 4 + 1) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small 1 4) by lia.
    rewrite Z.add_0_r.
    replace (gen * 256 + tag) with (tag + gen * 256) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 1) with (gen * 1024 + (tag * 4 + 1)) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small (tag * 4 + 1) 1024) by lia.
    rewrite Z.add_0_r. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 2) with (2 + (gen * 256 + tag) * 4) by lia.
    rewrite Z_mod_plus_full. reflexivity.
  - replace (gen * 1024 + tag * 4 + 2) with ((gen * 256 + tag) * 4 + 2) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small 2 4) by lia.
    rewrite Z.add_0_r.
    replace (gen * 256 + tag) with (tag + gen * 256) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 2) with (gen * 1024 + (tag * 4 + 2)) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small (tag * 4 + 2) 1024) by lia.
    rewrite Z.add_0_r. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 3) with (3 + (gen * 256 + tag) * 4) by lia.
    rewrite Z_mod_plus_full. reflexivity.
  - replace (gen * 1024 + tag * 4 + 3) with ((gen * 256 + tag) * 4 + 3) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small 3 4) by lia.
    rewrite Z.add_0_r.
    replace (gen * 256 + tag) with (tag + gen * 256) by lia.
    rewrite Z_mod_plus_full. apply Z.mod_small; lia.
  - replace (gen * 1024 + tag * 4 + 3) with (gen * 1024 + (tag * 4 + 3)) by lia.
    rewrite Z.div_add_l by lia.
    rewrite (Z.div_small (tag * 4 + 3) 1024) by lia.
    rewrite Z.add_0_r. apply Z.mod_small; lia.
Qed.

Definition next_free_slot_word (gen max_gen : Z) : Z :=
  if Z.geb gen max_gen then pack_slot_word max_gen 0 HExhausted
  else pack_slot_word (gen + 1) 0 HFree.

Theorem cabi_generation_no_wrap_no_aba :
  forall gen max_gen : Z,
    1 <= gen ->
    1 <= max_gen <= cabi_gen_mask ->
    let w := next_free_slot_word gen max_gen in
    (gen >= max_gen -> unpack_slot_state w = 3 /\ unpack_slot_gen w = max_gen) /\
    (gen < max_gen -> unpack_slot_state w = 0 /\ unpack_slot_gen w = gen + 1 /\ unpack_slot_gen w <= max_gen).
Proof.
  intros gen max_gen Hgen Hmax.
  unfold next_free_slot_word.
  destruct (Z.geb_spec gen max_gen) as [Hge | Hlt]; split; intros Hcond.
  - pose proof (cabi_slot_word_pack_unpack_bijective max_gen 0 HExhausted ltac:(lia) ltac:(unfold cabi_tag_mask; lia)) as [Hs [_ Hg]].
    simpl in Hs. exact (conj Hs Hg).
  - lia.
  - lia.
  - pose proof (cabi_slot_word_pack_unpack_bijective (gen + 1) 0 HFree ltac:(lia) ltac:(unfold cabi_tag_mask; lia)) as [Hs [_ Hg]].
    simpl in Hs. split; [exact Hs | split; [exact Hg | lia]].
Qed.
