(** SafrSSL M6 Tier 4 Zero-Axiom Rocq Theory: RFC 8446 Appendix A Handshake FSM (SafrSSL#18).
    Models all 14 HandshakePhase constructors from src/Tls13/Handshake.clef and proves:
      - PhaseRetired is absorbing across arbitrary event traces (client and server)
      - Fatal alert, protocol error, or unexpected message (including in PhaseConnected,
        matching src/Tls13/Handshake.clef:3959-3991) retires permanently
      - Duplicate HelloRetryRequest retires permanently
      - Server ClientAuthPolicy is immutable from initialization (including across HRR,
        matching src/Tls13/Handshake.clef:463,1636)
      - Server PSK resumption requires exact ticket_admissible_for_client_auth matching
        src/Tls13/Handshake.clef:873-882,3351 and restores ss_client_cert_verified
      - Optional client auth distinguishes ClientCertEmpty from ClientCertInvalid
        matching src/Tls13/Handshake.clef:3751-3774 (ClientCertInvalid retires permanently)
      - Reaching PhaseConnected on client requires accepted TLS 1.3 ServerHello,
        EncryptedExtensions, Finished, and (when not PSK-resumed) verified server Cert + CertVerify
      - Reaching PhaseConnected on server requires accepted ClientHello, client Finished,
        and (when ClientAuthRequired) verified client Cert (full or restored ticket) and
        (when non-PSK) verified client CertVerify. *)

From Stdlib Require Import ZArith Bool List Lia.
From SafrSslProofs Require Import SafrSslTier2Bridge SafrSslCombinerDowngrade.
Import ListNotations.
Open Scope Z_scope.

(** 1. Exact 14 HandshakePhase constructors matching src/Tls13/Handshake.clef *)

Inductive HandshakePhase : Type :=
  | PhaseStart
  | PhaseWaitServerHello
  | PhaseWaitServerHelloAfterHrr
  | PhaseWaitClientHello2
  | PhaseWaitEncryptedExtensions
  | PhaseWaitCertOrCr
  | PhaseWaitCertificate
  | PhaseWaitCertVerify
  | PhaseWaitFinished
  | PhaseWaitClientCert
  | PhaseWaitClientCertVerify
  | PhaseWaitClientFinished
  | PhaseConnected
  | PhaseRetired.

Inductive ClientAuthPolicy : Type :=
  | ClientAuthNone
  | ClientAuthOptional
  | ClientAuthRequired.

Inductive ClientCertOutcome : Type :=
  | ClientCertValid
  | ClientCertEmpty
  | ClientCertInvalid.

Record ServerPskTicket : Type := {
  tk_has_client_trust_ctx : bool;
  tk_peer_cert_validated : bool;
  tk_has_peer_leaf_fp : bool;
  tk_digest_matches : bool
}.

(* Exact mirror of serverTicketAdmissibleForClientAuth in src/Tls13/Handshake.clef:873-882. *)
Definition ticket_admissible_for_client_auth (pol : ClientAuthPolicy) (tk : ServerPskTicket) : bool :=
  match pol with
  | ClientAuthNone =>
      negb tk.(tk_has_client_trust_ctx) && negb tk.(tk_peer_cert_validated)
  | ClientAuthOptional =>
      tk.(tk_digest_matches) && (negb tk.(tk_peer_cert_validated) || tk.(tk_has_peer_leaf_fp))
  | ClientAuthRequired =>
      tk.(tk_peer_cert_validated) && tk.(tk_has_peer_leaf_fp) && tk.(tk_digest_matches)
  end.

Inductive HsEvent : Type :=
  | EvSendCh
  | EvRecvHrr (valid : bool)
  | EvRecvSh (sh_ok : bool) (psk_resumed : bool)
  | EvRecvEe
  | EvRecvCr
  | EvRecvCert (cert_ok : bool)
  | EvRecvCertVerify (cv_ok : bool)
  | EvRecvFinished (fin_ok : bool)
  | EvRecvNewSessionTicket (valid : bool)
  | EvRecvKeyUpdate (valid : bool)
  | EvRecvCh1 (ch_ok : bool) (need_hrr : bool) (tk_opt : option ServerPskTicket)
  | EvRecvCh2 (ch2_ok : bool) (tk_opt : option ServerPskTicket)
  | EvRecvClientCert (outcome : ClientCertOutcome)
  | EvRecvClientCertVerify (cv_ok : bool)
  | EvRecvClientFinished (fin_ok : bool)
  | EvFatalAlert
  | EvProtocolError.

(** 2. Client state machine and invariants *)

Record ClientState : Type := {
  cs_phase : HandshakePhase;
  cs_hrr_seen : bool;
  cs_sh_accepted : bool;
  cs_psk_resumed : bool;
  cs_ee_received : bool;
  cs_cert_verified : bool;
  cs_cv_verified : bool;
  cs_fin_verified : bool
}.

Definition init_client_state : ClientState :=
  {| cs_phase := PhaseStart;
     cs_hrr_seen := false;
     cs_sh_accepted := false;
     cs_psk_resumed := false;
     cs_ee_received := false;
     cs_cert_verified := false;
     cs_cv_verified := false;
     cs_fin_verified := false |}.

Definition retire_client (st : ClientState) : ClientState :=
  {| cs_phase := PhaseRetired;
     cs_hrr_seen := st.(cs_hrr_seen);
     cs_sh_accepted := st.(cs_sh_accepted);
     cs_psk_resumed := st.(cs_psk_resumed);
     cs_ee_received := st.(cs_ee_received);
     cs_cert_verified := st.(cs_cert_verified);
     cs_cv_verified := st.(cs_cv_verified);
     cs_fin_verified := st.(cs_fin_verified) |}.

Definition step_client (st : ClientState) (ev : HsEvent) : ClientState :=
  match st.(cs_phase), ev with
  | PhaseRetired, _ => st
  | _, EvFatalAlert => retire_client st
  | _, EvProtocolError => retire_client st
  | PhaseStart, EvSendCh =>
      {| cs_phase := PhaseWaitServerHello;
         cs_hrr_seen := false; cs_sh_accepted := false; cs_psk_resumed := false;
         cs_ee_received := false; cs_cert_verified := false; cs_cv_verified := false;
         cs_fin_verified := false |}
  | PhaseWaitServerHello, EvRecvHrr true =>
      {| cs_phase := PhaseWaitServerHelloAfterHrr;
         cs_hrr_seen := true; cs_sh_accepted := false; cs_psk_resumed := false;
         cs_ee_received := false; cs_cert_verified := false; cs_cv_verified := false;
         cs_fin_verified := false |}
  | PhaseWaitServerHello, EvRecvSh true psk =>
      {| cs_phase := PhaseWaitEncryptedExtensions;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := true; cs_psk_resumed := psk;
         cs_ee_received := false; cs_cert_verified := false; cs_cv_verified := false;
         cs_fin_verified := false |}
  | PhaseWaitServerHelloAfterHrr, EvRecvHrr _ =>
      retire_client st
  | PhaseWaitServerHelloAfterHrr, EvRecvSh true psk =>
      {| cs_phase := PhaseWaitEncryptedExtensions;
         cs_hrr_seen := true; cs_sh_accepted := true; cs_psk_resumed := psk;
         cs_ee_received := false; cs_cert_verified := false; cs_cv_verified := false;
         cs_fin_verified := false |}
  | PhaseWaitEncryptedExtensions, EvRecvEe =>
      {| cs_phase := if st.(cs_psk_resumed) then PhaseWaitFinished else PhaseWaitCertOrCr;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := st.(cs_sh_accepted);
         cs_psk_resumed := st.(cs_psk_resumed); cs_ee_received := true;
         cs_cert_verified := false; cs_cv_verified := false; cs_fin_verified := false |}
  | PhaseWaitCertOrCr, EvRecvCr =>
      {| cs_phase := PhaseWaitCertificate;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := st.(cs_sh_accepted);
         cs_psk_resumed := st.(cs_psk_resumed); cs_ee_received := st.(cs_ee_received);
         cs_cert_verified := false; cs_cv_verified := false; cs_fin_verified := false |}
  | PhaseWaitCertOrCr, EvRecvCert true =>
      {| cs_phase := PhaseWaitCertVerify;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := st.(cs_sh_accepted);
         cs_psk_resumed := st.(cs_psk_resumed); cs_ee_received := st.(cs_ee_received);
         cs_cert_verified := true; cs_cv_verified := false; cs_fin_verified := false |}
  | PhaseWaitCertificate, EvRecvCert true =>
      {| cs_phase := PhaseWaitCertVerify;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := st.(cs_sh_accepted);
         cs_psk_resumed := st.(cs_psk_resumed); cs_ee_received := st.(cs_ee_received);
         cs_cert_verified := true; cs_cv_verified := false; cs_fin_verified := false |}
  | PhaseWaitCertVerify, EvRecvCertVerify true =>
      {| cs_phase := PhaseWaitFinished;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := st.(cs_sh_accepted);
         cs_psk_resumed := st.(cs_psk_resumed); cs_ee_received := st.(cs_ee_received);
         cs_cert_verified := st.(cs_cert_verified); cs_cv_verified := true;
         cs_fin_verified := false |}
  | PhaseWaitFinished, EvRecvFinished true =>
      {| cs_phase := PhaseConnected;
         cs_hrr_seen := st.(cs_hrr_seen); cs_sh_accepted := st.(cs_sh_accepted);
         cs_psk_resumed := st.(cs_psk_resumed); cs_ee_received := st.(cs_ee_received);
         cs_cert_verified := st.(cs_cert_verified); cs_cv_verified := st.(cs_cv_verified);
         cs_fin_verified := true |}
  (* Matching src/Tls13/Handshake.clef:3959-3968: only valid NST and KeyUpdate accepted post-handshake. *)
  | PhaseConnected, EvRecvNewSessionTicket true => st
  | PhaseConnected, EvRecvKeyUpdate true => st
  | _, _ => retire_client st
  end.

Fixpoint run_client (st : ClientState) (evs : list HsEvent) : ClientState :=
  match evs with
  | [] => st
  | e :: rest => run_client (step_client st e) rest
  end.

Theorem client_retired_is_absorbing :
  forall (st : ClientState) (evs : list HsEvent),
    st.(cs_phase) = PhaseRetired ->
    (run_client st evs).(cs_phase) = PhaseRetired.
Proof.
  intros st evs. revert st.
  induction evs as [| e rest IH]; intros st Hret; simpl.
  - exact Hret.
  - apply IH. unfold step_client. rewrite Hret. exact Hret.
Qed.

Theorem client_fatal_alert_or_error_retires_permanently :
  forall (st : ClientState) (rest : list HsEvent),
    (run_client (step_client st EvFatalAlert) rest).(cs_phase) = PhaseRetired /\
    (run_client (step_client st EvProtocolError) rest).(cs_phase) = PhaseRetired.
Proof.
  intros st rest.
  split; apply client_retired_is_absorbing; unfold step_client; destruct (cs_phase st) eqn:Hph; simpl; try reflexivity; exact Hph.
Qed.

Theorem duplicate_hrr_retires_permanently :
  forall (st : ClientState) (valid : bool) (rest : list HsEvent),
    st.(cs_phase) = PhaseWaitServerHelloAfterHrr ->
    (run_client (step_client st (EvRecvHrr valid)) rest).(cs_phase) = PhaseRetired.
Proof.
  intros st valid rest Hph.
  apply client_retired_is_absorbing.
  unfold step_client. rewrite Hph. reflexivity.
Qed.

Definition client_inv (st : ClientState) : Prop :=
  match st.(cs_phase) with
  | PhaseWaitEncryptedExtensions =>
      st.(cs_sh_accepted) = true
  | PhaseWaitCertOrCr =>
      st.(cs_sh_accepted) = true /\ st.(cs_ee_received) = true /\ st.(cs_psk_resumed) = false
  | PhaseWaitCertificate =>
      st.(cs_sh_accepted) = true /\ st.(cs_ee_received) = true /\ st.(cs_psk_resumed) = false
  | PhaseWaitCertVerify =>
      st.(cs_sh_accepted) = true /\ st.(cs_ee_received) = true /\
      st.(cs_psk_resumed) = false /\ st.(cs_cert_verified) = true
  | PhaseWaitFinished =>
      st.(cs_sh_accepted) = true /\ st.(cs_ee_received) = true /\
      (st.(cs_psk_resumed) = false -> st.(cs_cert_verified) = true /\ st.(cs_cv_verified) = true)
  | PhaseConnected =>
      st.(cs_sh_accepted) = true /\ st.(cs_ee_received) = true /\
      st.(cs_fin_verified) = true /\
      (st.(cs_psk_resumed) = false -> st.(cs_cert_verified) = true /\ st.(cs_cv_verified) = true)
  | _ => True
  end.

Lemma step_client_preserves_inv :
  forall st ev, client_inv st -> client_inv (step_client st ev).
Proof.
  intros st ev Hinv.
  destruct st as [ph hrr sh psk ee cv_c cv fin]; simpl in *.
  destruct ph; destruct ev; simpl in *;
    try (destruct valid); try (destruct sh_ok); try (destruct psk_resumed);
    try (destruct cert_ok); try (destruct cv_ok); try (destruct fin_ok);
    try (destruct psk);
    unfold step_client, client_inv in *; simpl in *;
    intuition (try discriminate; try reflexivity).
Qed.

Theorem client_connected_requires_full_rfc8446_authentication :
  forall evs : list HsEvent,
    let st := run_client init_client_state evs in
    st.(cs_phase) = PhaseConnected ->
    st.(cs_sh_accepted) = true /\
    st.(cs_ee_received) = true /\
    st.(cs_fin_verified) = true /\
    (st.(cs_psk_resumed) = false -> st.(cs_cert_verified) = true /\ st.(cs_cv_verified) = true).
Proof.
  intros evs st Hconn.
  assert (Hrun : forall s tr, client_inv s -> client_inv (run_client s tr)).
  {
    intros s tr. revert s.
    induction tr as [| e rest IH]; intros s Hinv; simpl.
    - exact Hinv.
    - apply IH. apply step_client_preserves_inv. exact Hinv.
  }
  pose proof (Hrun init_client_state evs I) as Hinv.
  change (client_inv st) in Hinv.
  unfold client_inv in Hinv. rewrite Hconn in Hinv. exact Hinv.
Qed.

(** 3. Server state machine with immutable ClientAuthPolicy, gated PSK resumption,
       and ClientCertEmpty vs ClientCertInvalid separation *)

Record ServerState : Type := {
  ss_phase : HandshakePhase;
  ss_ch_accepted : bool;
  ss_hrr_sent : bool;
  ss_psk_resumed : bool;
  ss_client_auth : ClientAuthPolicy;
  ss_client_cert_verified : bool;
  ss_client_cv_verified : bool;
  ss_client_fin_verified : bool
}.

(* Matching src/Tls13/Handshake.clef:463,1636: ClientAuthPol is fixed at connection creation. *)
Definition init_server_state (pol : ClientAuthPolicy) : ServerState :=
  {| ss_phase := PhaseStart;
     ss_ch_accepted := false;
     ss_hrr_sent := false;
     ss_psk_resumed := false;
     ss_client_auth := pol;
     ss_client_cert_verified := false;
     ss_client_cv_verified := false;
     ss_client_fin_verified := false |}.

Definition retire_server (st : ServerState) : ServerState :=
  {| ss_phase := PhaseRetired;
     ss_ch_accepted := st.(ss_ch_accepted);
     ss_hrr_sent := st.(ss_hrr_sent);
     ss_psk_resumed := st.(ss_psk_resumed);
     ss_client_auth := st.(ss_client_auth);
     ss_client_cert_verified := st.(ss_client_cert_verified);
     ss_client_cv_verified := st.(ss_client_cv_verified);
     ss_client_fin_verified := st.(ss_client_fin_verified) |}.

Definition needs_client_cert (pol : ClientAuthPolicy) : bool :=
  match pol with
  | ClientAuthNone => false
  | ClientAuthOptional => true
  | ClientAuthRequired => true
  end.

Definition accept_server_ch (st : ServerState) (hrr_sent : bool) (tk_opt : option ServerPskTicket) : ServerState :=
  match tk_opt with
  | Some tk =>
      if ticket_admissible_for_client_auth st.(ss_client_auth) tk then
        {| ss_phase := PhaseWaitClientFinished;
           ss_ch_accepted := true; ss_hrr_sent := hrr_sent; ss_psk_resumed := true;
           ss_client_auth := st.(ss_client_auth);
           ss_client_cert_verified := tk.(tk_peer_cert_validated);
           ss_client_cv_verified := false; ss_client_fin_verified := false |}
      else
        {| ss_phase := if needs_client_cert st.(ss_client_auth) then PhaseWaitClientCert else PhaseWaitClientFinished;
           ss_ch_accepted := true; ss_hrr_sent := hrr_sent; ss_psk_resumed := false;
           ss_client_auth := st.(ss_client_auth);
           ss_client_cert_verified := false; ss_client_cv_verified := false; ss_client_fin_verified := false |}
  | None =>
      {| ss_phase := if needs_client_cert st.(ss_client_auth) then PhaseWaitClientCert else PhaseWaitClientFinished;
         ss_ch_accepted := true; ss_hrr_sent := hrr_sent; ss_psk_resumed := false;
         ss_client_auth := st.(ss_client_auth);
         ss_client_cert_verified := false; ss_client_cv_verified := false; ss_client_fin_verified := false |}
  end.

Definition step_server (st : ServerState) (ev : HsEvent) : ServerState :=
  match st.(ss_phase), ev with
  | PhaseRetired, _ => st
  | _, EvFatalAlert => retire_server st
  | _, EvProtocolError => retire_server st
  | PhaseStart, EvRecvCh1 true true _ =>
      {| ss_phase := PhaseWaitClientHello2;
         ss_ch_accepted := false; ss_hrr_sent := true; ss_psk_resumed := false;
         ss_client_auth := st.(ss_client_auth);
         ss_client_cert_verified := false; ss_client_cv_verified := false;
         ss_client_fin_verified := false |}
  | PhaseStart, EvRecvCh1 true false tk_opt =>
      accept_server_ch st false tk_opt
  | PhaseWaitClientHello2, EvRecvCh2 true tk_opt =>
      accept_server_ch st true tk_opt
  (* Matching src/Tls13/Handshake.clef:3751-3774:
     ClientCertEmpty allowed only under ClientAuthOptional; ClientCertInvalid ALWAYS retires. *)
  | PhaseWaitClientCert, EvRecvClientCert ClientCertValid =>
      {| ss_phase := PhaseWaitClientCertVerify;
         ss_ch_accepted := st.(ss_ch_accepted); ss_hrr_sent := st.(ss_hrr_sent);
         ss_psk_resumed := st.(ss_psk_resumed);
         ss_client_auth := st.(ss_client_auth); ss_client_cert_verified := true;
         ss_client_cv_verified := false; ss_client_fin_verified := false |}
  | PhaseWaitClientCert, EvRecvClientCert ClientCertEmpty =>
      match st.(ss_client_auth) with
      | ClientAuthOptional =>
          {| ss_phase := PhaseWaitClientFinished;
             ss_ch_accepted := st.(ss_ch_accepted); ss_hrr_sent := st.(ss_hrr_sent);
             ss_psk_resumed := st.(ss_psk_resumed);
             ss_client_auth := st.(ss_client_auth); ss_client_cert_verified := false;
             ss_client_cv_verified := false; ss_client_fin_verified := false |}
      | _ => retire_server st
      end
  | PhaseWaitClientCert, EvRecvClientCert ClientCertInvalid =>
      retire_server st
  | PhaseWaitClientCertVerify, EvRecvClientCertVerify true =>
      {| ss_phase := PhaseWaitClientFinished;
         ss_ch_accepted := st.(ss_ch_accepted); ss_hrr_sent := st.(ss_hrr_sent);
         ss_psk_resumed := st.(ss_psk_resumed);
         ss_client_auth := st.(ss_client_auth);
         ss_client_cert_verified := st.(ss_client_cert_verified);
         ss_client_cv_verified := true; ss_client_fin_verified := false |}
  | PhaseWaitClientFinished, EvRecvClientFinished true =>
      {| ss_phase := PhaseConnected;
         ss_ch_accepted := st.(ss_ch_accepted); ss_hrr_sent := st.(ss_hrr_sent);
         ss_psk_resumed := st.(ss_psk_resumed);
         ss_client_auth := st.(ss_client_auth);
         ss_client_cert_verified := st.(ss_client_cert_verified);
         ss_client_cv_verified := st.(ss_client_cv_verified);
         ss_client_fin_verified := true |}
  (* Matching src/Tls13/Handshake.clef:3987-3991: only valid KeyUpdate accepted post-handshake. *)
  | PhaseConnected, EvRecvKeyUpdate true => st
  | _, _ => retire_server st
  end.

Fixpoint run_server (st : ServerState) (evs : list HsEvent) : ServerState :=
  match evs with
  | [] => st
  | e :: rest => run_server (step_server st e) rest
  end.

Theorem server_retired_is_absorbing :
  forall (st : ServerState) (evs : list HsEvent),
    st.(ss_phase) = PhaseRetired ->
    (run_server st evs).(ss_phase) = PhaseRetired.
Proof.
  intros st evs. revert st.
  induction evs as [| e rest IH]; intros st Hret; simpl.
  - exact Hret.
  - apply IH. unfold step_server. rewrite Hret. exact Hret.
Qed.

Theorem server_fatal_alert_or_error_retires_permanently :
  forall (st : ServerState) (rest : list HsEvent),
    (run_server (step_server st EvFatalAlert) rest).(ss_phase) = PhaseRetired /\
    (run_server (step_server st EvProtocolError) rest).(ss_phase) = PhaseRetired.
Proof.
  intros st rest.
  split; apply server_retired_is_absorbing; unfold step_server; destruct (ss_phase st) eqn:Hph; simpl; try reflexivity; exact Hph.
Qed.

Lemma step_server_preserves_client_auth :
  forall st ev, (step_server st ev).(ss_client_auth) = st.(ss_client_auth).
Proof.
  intros st ev.
  destruct st as [ph ch hrr psk pol cert cv fin]; simpl in *.
  destruct ph; destruct ev; simpl in *;
    try (destruct valid); try (destruct sh_ok); try (destruct psk_resumed);
    try (destruct cert_ok); try (destruct cv_ok); try (destruct fin_ok);
    try (destruct ch_ok); try (destruct need_hrr); try (destruct ch2_ok);
    try (destruct outcome); try (destruct tk_opt as [tk |]);
    try (destruct pol);
    unfold step_server, accept_server_ch; simpl;
    repeat (match goal with
            | |- context[if ?b then _ else _] => destruct b; simpl
            end);
    reflexivity.
Qed.

Theorem server_client_auth_policy_immutable :
  forall (pol : ClientAuthPolicy) (evs : list HsEvent),
    (run_server (init_server_state pol) evs).(ss_client_auth) = pol.
Proof.
  intros pol evs.
  assert (Hrun : forall s tr, (run_server s tr).(ss_client_auth) = s.(ss_client_auth)).
  {
    intros s tr. revert s.
    induction tr as [| e rest IH]; intros s; simpl.
    - reflexivity.
    - rewrite IH. apply step_server_preserves_client_auth.
  }
  rewrite Hrun. reflexivity.
Qed.

Theorem optional_client_cert_invalid_retires_permanently :
  forall (rest : list HsEvent),
    let st_wait := step_server (init_server_state ClientAuthOptional) (EvRecvCh1 true false None) in
    st_wait.(ss_phase) = PhaseWaitClientCert /\
    (step_server st_wait (EvRecvClientCert ClientCertEmpty)).(ss_phase) = PhaseWaitClientFinished /\
    (run_server (step_server st_wait (EvRecvClientCert ClientCertInvalid)) rest).(ss_phase) = PhaseRetired.
Proof.
  intros rest st_wait.
  split; [reflexivity | split; [reflexivity |]].
  apply server_retired_is_absorbing. reflexivity.
Qed.

Theorem connected_unexpected_message_retires_permanently :
  forall (cst : ClientState) (sst : ServerState) (rest : list HsEvent),
    cst.(cs_phase) = PhaseConnected ->
    sst.(ss_phase) = PhaseConnected ->
    (run_client (step_client cst (EvRecvFinished true)) rest).(cs_phase) = PhaseRetired /\
    (run_client (step_client cst (EvRecvKeyUpdate false)) rest).(cs_phase) = PhaseRetired /\
    (run_server (step_server sst (EvRecvNewSessionTicket true)) rest).(ss_phase) = PhaseRetired /\
    (run_server (step_server sst (EvRecvClientFinished true)) rest).(ss_phase) = PhaseRetired /\
    (run_server (step_server sst (EvRecvKeyUpdate false)) rest).(ss_phase) = PhaseRetired.
Proof.
  intros cst sst rest Hc Hs.
  split.
  - apply client_retired_is_absorbing. unfold step_client. rewrite Hc. reflexivity.
  - split.
    + apply client_retired_is_absorbing. unfold step_client. rewrite Hc. reflexivity.
    + split.
      * apply server_retired_is_absorbing. unfold step_server. rewrite Hs. reflexivity.
      * split.
        -- apply server_retired_is_absorbing. unfold step_server. rewrite Hs. reflexivity.
        -- apply server_retired_is_absorbing. unfold step_server. rewrite Hs. reflexivity.
Qed.

Definition server_inv (st : ServerState) : Prop :=
  match st.(ss_phase) with
  | PhaseWaitClientCert =>
      st.(ss_ch_accepted) = true /\ st.(ss_psk_resumed) = false
  | PhaseWaitClientCertVerify =>
      st.(ss_ch_accepted) = true /\ st.(ss_psk_resumed) = false /\
      st.(ss_client_cert_verified) = true
  | PhaseWaitClientFinished =>
      st.(ss_ch_accepted) = true /\
      (st.(ss_client_auth) = ClientAuthRequired ->
         st.(ss_client_cert_verified) = true /\
         (st.(ss_psk_resumed) = false -> st.(ss_client_cv_verified) = true))
  | PhaseConnected =>
      st.(ss_ch_accepted) = true /\
      st.(ss_client_fin_verified) = true /\
      (st.(ss_client_auth) = ClientAuthRequired ->
         st.(ss_client_cert_verified) = true /\
         (st.(ss_psk_resumed) = false -> st.(ss_client_cv_verified) = true))
  | _ => True
  end.

Lemma accept_server_ch_preserves_inv :
  forall st hrr tk_opt, server_inv (accept_server_ch st hrr tk_opt).
Proof.
  intros st hrr tk_opt.
  destruct st as [ph ch hs psk pol cert cv fin]; simpl in *.
  unfold accept_server_ch.
  destruct tk_opt as [tk |]; simpl.
  - destruct (ticket_admissible_for_client_auth pol tk) eqn:Hadm; simpl.
    + split; [reflexivity |].
      intros Hreq. simpl in Hreq. rewrite Hreq in Hadm.
      unfold ticket_admissible_for_client_auth in Hadm.
      repeat rewrite Bool.andb_true_iff in Hadm.
      destruct Hadm as [[Hval _] _].
      split; [exact Hval | intro Hbad; discriminate Hbad].
    + destruct pol; simpl;
        [ split; [reflexivity | intro Hbad; discriminate Hbad]
        | split; reflexivity
        | split; reflexivity ].
  - destruct pol; simpl;
      [ split; [reflexivity | intro Hbad; discriminate Hbad]
      | split; reflexivity
      | split; reflexivity ].
Qed.

Lemma step_server_preserves_inv :
  forall st ev, server_inv st -> server_inv (step_server st ev).
Proof.
  intros st ev Hinv.
  destruct st as [ph ch hrr psk pol cert cv fin]; simpl in *.
  destruct ph; destruct ev; simpl in *;
    try (destruct valid); try (destruct sh_ok); try (destruct psk_resumed);
    try (destruct ch_ok); try (destruct need_hrr); try (destruct ch2_ok);
    try (destruct cert_ok); try (destruct cv_ok); try (destruct fin_ok);
    try (destruct outcome); try (destruct pol); try (destruct psk);
    try (apply accept_server_ch_preserves_inv);
    unfold step_server, server_inv in *; simpl in *;
    intuition (try discriminate; try reflexivity).
Qed.

Theorem server_connected_requires_rfc8446_and_mtls_completeness :
  forall (pol : ClientAuthPolicy) (evs : list HsEvent),
    let st := run_server (init_server_state pol) evs in
    st.(ss_phase) = PhaseConnected ->
    st.(ss_ch_accepted) = true /\
    st.(ss_client_fin_verified) = true /\
    st.(ss_client_auth) = pol /\
    (pol = ClientAuthRequired ->
       st.(ss_client_cert_verified) = true /\
       (st.(ss_psk_resumed) = false -> st.(ss_client_cv_verified) = true)).
Proof.
  intros pol evs st Hconn.
  assert (Hrun : forall s tr, server_inv s -> server_inv (run_server s tr)).
  {
    intros s tr. revert s.
    induction tr as [| e rest IH]; intros s Hinv; simpl.
    - exact Hinv.
    - apply IH. apply step_server_preserves_inv. exact Hinv.
  }
  pose proof (Hrun (init_server_state pol) evs I) as Hinv.
  pose proof (server_client_auth_policy_immutable pol evs) as Hpol.
  change (server_inv st) in Hinv.
  change (st.(ss_client_auth) = pol) in Hpol.
  unfold server_inv in Hinv. rewrite Hconn in Hinv.
  rewrite Hpol in Hinv.
  destruct Hinv as [Hch [Hfin Hmtls]].
  split; [exact Hch | split; [exact Hfin | split; [exact Hpol | exact Hmtls]]].
Qed.

(** 4. Concrete positive-reachability and ticket-inadmissibility witnesses *)

Theorem client_full_1rtt_reachable :
  let st := run_client init_client_state
              [ EvSendCh;
                EvRecvSh true false;
                EvRecvEe;
                EvRecvCert true;
                EvRecvCertVerify true;
                EvRecvFinished true;
                EvRecvKeyUpdate true ] in
  st.(cs_phase) = PhaseConnected /\
  st.(cs_cert_verified) = true /\
  st.(cs_cv_verified) = true /\
  st.(cs_fin_verified) = true.
Proof.
  repeat split; reflexivity.
Qed.

Theorem server_mtls_required_reachable :
  let st := run_server (init_server_state ClientAuthRequired)
              [ EvRecvCh1 true true None;
                EvRecvCh2 true None;
                EvRecvClientCert ClientCertValid;
                EvRecvClientCertVerify true;
                EvRecvClientFinished true;
                EvRecvKeyUpdate true ] in
  st.(ss_phase) = PhaseConnected /\
  st.(ss_client_auth) = ClientAuthRequired /\
  st.(ss_psk_resumed) = false /\
  st.(ss_client_cert_verified) = true /\
  st.(ss_client_cv_verified) = true /\
  st.(ss_client_fin_verified) = true.
Proof.
  repeat split; reflexivity.
Qed.

Theorem server_psk_resumption_reachable :
  let tk_ok := {| tk_has_client_trust_ctx := true;
                  tk_peer_cert_validated := true;
                  tk_has_peer_leaf_fp := true;
                  tk_digest_matches := true |} in
  let tk_unauth := {| tk_has_client_trust_ctx := true;
                      tk_peer_cert_validated := false;
                      tk_has_peer_leaf_fp := false;
                      tk_digest_matches := true |} in
  let st_ok := run_server (init_server_state ClientAuthRequired)
                 [ EvRecvCh1 true false (Some tk_ok);
                   EvRecvClientFinished true;
                   EvRecvKeyUpdate true ] in
  let st_rej := step_server (init_server_state ClientAuthRequired)
                  (EvRecvCh1 true false (Some tk_unauth)) in
  st_ok.(ss_phase) = PhaseConnected /\
  st_ok.(ss_client_auth) = ClientAuthRequired /\
  st_ok.(ss_psk_resumed) = true /\
  st_ok.(ss_client_cert_verified) = true /\
  st_ok.(ss_client_fin_verified) = true /\
  st_rej.(ss_phase) = PhaseWaitClientCert /\
  st_rej.(ss_psk_resumed) = false.
Proof.
  repeat split; reflexivity.
Qed.
