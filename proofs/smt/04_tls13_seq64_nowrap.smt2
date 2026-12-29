; SafrSSL#17 SMT-LIB2 Non-Vacuity Query Family 04: TLS 1.3 64-bit Sequence Number Non-Wrap
(set-logic QF_LIA)

(define-fun MAXW () Int 4294967295)
(define-fun MOD32 () Int 4294967296)
(define-fun MAX64 () Int 18446744073709551615)

(declare-const hi Int)
(declare-const lo Int)
(declare-const nh Int)
(declare-const nl Int)

(define-fun seqVal ((h Int) (l Int)) Int (+ (* h MOD32) l))

(define-fun brCarry () Bool (= lo MAXW))
(define-fun brNoCarry () Bool (< lo MAXW))

(define-fun H () Bool
  (and (>= hi 0) (<= hi MAXW)
       (>= lo 0) (<= lo MAXW)
       (not (and (= hi MAXW) (= lo MAXW)))
       (= nh (ite brCarry (+ hi 1) hi))
       (= nl (ite brCarry 0 (+ lo 1)))))

(define-fun C1 () Bool (and (>= nh 0) (<= nh MAXW)))
(define-fun C2 () Bool (and (>= nl 0) (<= nl MAXW)))
(define-fun C3 () Bool (= (seqVal nh nl) (+ (seqVal hi lo) 1)))
(define-fun C4 () Bool (<= (seqVal nh nl) MAX64))

(echo "SAT_H")
(push 1)
(assert H)
(check-sat)
(pop 1)

(echo "SAT_H_AND_BR_CARRY")
(push 1)
(assert H)
(assert brCarry)
(check-sat)
(pop 1)

(echo "SAT_H_AND_BR_NOCARRY")
(push 1)
(assert H)
(assert brNoCarry)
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
