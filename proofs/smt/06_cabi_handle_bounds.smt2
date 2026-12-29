; SafrSSL#17 SMT-LIB2 Non-Vacuity Query Family 06: C-ABI Generation-Indexed Handle Bounds
(set-logic QF_LIA)

(define-fun TAG_MASK () Int 255)
(define-fun SLOT_MASK () Int 4095)
(define-fun GEN_MASK () Int 16777215)
(define-fun TABLE_MASK () Int 255)

(declare-const tid Int)
(declare-const slot Int)
(declare-const gen Int)
(declare-const tag Int)
(declare-const tid2 Int)
(declare-const slot2 Int)
(declare-const gen2 Int)
(declare-const tag2 Int)
(declare-const maxGen Int)
(declare-const nextState Int)
(declare-const nextGen Int)

(define-fun token () Int
  (+ (* tid 17592186044416) (* gen 1048576) (* slot 256) tag))

(define-fun token2 () Int
  (+ (* tid2 17592186044416) (* gen2 1048576) (* slot2 256) tag2))

; nextState: 0 = FREE, 3 = EXHAUSTED
(define-fun H () Bool
  (and (>= tid 1) (<= tid TABLE_MASK)
       (>= slot 0) (<= slot SLOT_MASK)
       (>= gen 1) (<= gen GEN_MASK)
       (>= tag 1) (<= tag TAG_MASK)
       (>= tid2 1) (<= tid2 TABLE_MASK)
       (>= slot2 0) (<= slot2 SLOT_MASK)
       (>= gen2 1) (<= gen2 GEN_MASK)
       (>= tag2 1) (<= tag2 TAG_MASK)
       (>= maxGen 1) (<= maxGen GEN_MASK)
       (= nextState (ite (>= gen maxGen) 3 0))
       (= nextGen (ite (>= gen maxGen) maxGen (+ gen 1)))))

(define-fun antC2 () Bool (>= gen maxGen))
(define-fun antC3 () Bool (< gen maxGen))
(define-fun antC4 () Bool (= token token2))

(define-fun C1 () Bool (> token 0))
(define-fun C2 () Bool (=> antC2 (and (= nextState 3) (= nextGen maxGen))))
(define-fun C3 () Bool (=> antC3 (and (= nextState 0) (= nextGen (+ gen 1)) (<= nextGen maxGen))))
(define-fun C4 () Bool (=> antC4 (and (= tid tid2) (= slot slot2) (= gen gen2) (= tag tag2))))

(echo "SAT_H")
(push 1)
(assert H)
(check-sat)
(pop 1)

(echo "SAT_H_AND_ANT_C2")
(push 1)
(assert H)
(assert antC2)
(check-sat)
(pop 1)

(echo "SAT_H_AND_ANT_C3")
(push 1)
(assert H)
(assert antC3)
(check-sat)
(pop 1)

(echo "SAT_H_AND_ANT_C4")
(push 1)
(assert H)
(assert antC4)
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

(echo "SAT_NOT_C4")
(push 1)
(assert (not C4))
(check-sat)
(pop 1)

(echo "UNSAT_H_AND_NOT_C")
(push 1)
(assert H)
(assert (not (and C1 C2 C3 C4)))
(check-sat)
(pop 1)
