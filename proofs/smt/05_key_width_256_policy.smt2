; SafrSSL#17 SMT-LIB2 Non-Vacuity Query Family 05: Fixed 256-bit Key Widths & Strict Profile Amber Block
; TLS 1.3 wire codes: 4866 = 0x1302 (AES-256-GCM-SHA384), 4867 = 0x1303 (ChaCha20-Poly1305-SHA256), 4865 = 0x1301 (AES-128-GCM-SHA256 Amber)
; Profile codes: 0 = DefaultPq, 1 = PurePq, 2 = PqStrict, 3 = Cnsa20, 4 = NistGeneralInterop
(set-logic QF_LIA)

(declare-const suite Int)
(declare-const profile Int)
(declare-const allow128 Bool)
(declare-const kb Int)
(declare-const adm Bool)

(define-fun isGreen ((s Int)) Bool (or (= s 4866) (= s 4867)))
(define-fun keyBytes ((s Int)) Int
  (ite (or (= s 4866) (= s 4867)) 32 (ite (= s 4865) 16 0)))
(define-fun strictNoAmber ((p Int)) Bool (or (= p 1) (= p 2) (= p 3)))
(define-fun admitted ((p Int) (s Int) (al Bool)) Bool
  (ite (= p 3)
    (= s 4866)
    (ite (isGreen s) true
      (ite (strictNoAmber p) false
        (ite (= s 4865) al false)))))

(define-fun H () Bool
  (and (or (= suite 4866) (= suite 4867) (= suite 4865))
       (or (= profile 0) (= profile 1) (= profile 2) (= profile 3) (= profile 4))
       (= kb (keyBytes suite))
       (= adm (admitted profile suite allow128))))

(define-fun antC1 () Bool (isGreen suite))
(define-fun antC2 () Bool (and (= suite 4865) (strictNoAmber profile)))
(define-fun antC3 () Bool (and (= suite 4865) (not (strictNoAmber profile)) (= allow128 false)))
(define-fun antC4 () Bool (and (= profile 3) (= suite 4867)))
(define-fun antC5 () Bool (and (= profile 3) (= suite 4866)))

(define-fun C1 () Bool (=> antC1 (= kb 32)))
(define-fun C2 () Bool (=> antC2 (not adm)))
(define-fun C3 () Bool (=> antC3 (not adm)))
(define-fun C4 () Bool (=> antC4 (not adm)))
(define-fun C5 () Bool (=> antC5 adm))

(echo "SAT_H")
(push 1)
(assert H)
(check-sat)
(pop 1)

(echo "SAT_H_AND_ANT_C1")
(push 1)
(assert H)
(assert antC1)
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

(echo "SAT_H_AND_ANT_C5")
(push 1)
(assert H)
(assert antC5)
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

(echo "SAT_NOT_C5")
(push 1)
(assert (not C5))
(check-sat)
(pop 1)

(echo "UNSAT_H_AND_NOT_C")
(push 1)
(assert H)
(assert (not (and C1 C2 C3 C4 C5)))
(check-sat)
(pop 1)
