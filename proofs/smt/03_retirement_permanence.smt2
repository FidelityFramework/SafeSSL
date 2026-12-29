; SafrSSL#17 SMT-LIB2 Non-Vacuity Query Family 03: Permanent Retirement on Terminal Error
; Exact src/Asn1/Asn1.clef state codes: STATE_ACTIVE = 1, STATE_RETIRED = 2, STATE_COMPLETE = 3
(set-logic QF_LIA)

(declare-const s0 Int)
(declare-const err1 Bool)
(declare-const done1 Bool)
(declare-const err2 Bool)
(declare-const done2 Bool)

(define-fun step ((s Int) (err Bool) (dn Bool)) Int
  (ite (= s 2) 2
    (ite err 2
      (ite (= s 3) 3
        (ite dn 3 1)))))

(define-fun s1 () Int (step s0 err1 done1))
(define-fun s2 () Int (step s1 err2 done2))

(define-fun H () Bool
  (and (or (= s0 1) (= s0 2) (= s0 3))
       (= err1 true)))

(define-fun C1 () Bool (= s1 2))
(define-fun C2 () Bool (= s2 2))

(echo "SAT_H")
(push 1)
(assert H)
(check-sat)
(pop 1)

(echo "SAT_NOT_C1")
(push 1)
(assert (not C1))
(check-sat)
(pop 1)

(echo "SAT_NOT_C2")
(push 1)
(assert (not C2))
(check-sat)
(pop 1)

(echo "UNSAT_H_AND_NOT_C")
(push 1)
(assert H)
(assert (not (and C1 C2)))
(check-sat)
(pop 1)
