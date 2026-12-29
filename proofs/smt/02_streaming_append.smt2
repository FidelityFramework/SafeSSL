; SafrSSL#17 SMT-LIB2 Non-Vacuity Query Family 02: Streaming Decoder Append Invariant
(set-logic QF_LIA)

(declare-const u Int)
(declare-const k Int)
(declare-const cap Int)

(define-fun H () Bool
  (and (>= u 0)
       (<= u cap)
       (>= k 0)
       (<= k (- cap u))))

(define-fun newUsed () Int (+ u k))
(define-fun C1 () Bool (>= newUsed 0))
(define-fun C2 () Bool (<= newUsed cap))
(define-fun C3 () Bool (>= newUsed u))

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

(echo "SAT_NOT_C3")
(push 1)
(assert (not C3))
(check-sat)
(pop 1)

(echo "UNSAT_H_AND_NOT_C")
(push 1)
(assert H)
(assert (not (and C1 C2 C3)))
(check-sat)
(pop 1)
