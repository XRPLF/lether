/* lether.h: the C2 relations of the Lether port as a library for xrpld.
 *
 * Ring R_q = Z_q[x]/(x^64 + 1) with q = 8796093022933 (log q 43.0). A
 * polynomial is LETHER_D int64 coefficients; a vector of k polynomials is
 * k * LETHER_D consecutive coefficients. The library reduces every input
 * coefficient modulo q, so a caller may pass [0, q) or centred values.
 *
 * Keys and ciphertexts (the mmPKE of c2-rel-data.sage):
 *   public key  b = A^T s + e        LETHER_N polynomials, s and e binary
 *   encryption  c = A r + e_u        LETHER_M polynomials, one per encryption
 *               v_i = <b_i, r> + y_i + DELTA m_i, one part per key b_i
 *   DELTA = round(q / (2t + 2)); a balance message has t added to every
 *   coefficient, a transfer message has not.
 *
 * Calls of one relation must not run at the same time: each relation keeps
 * its statement in memory of its own. Calls of different relations may.
 */
#ifndef LETHER_H
#define LETHER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__)
#define LETHER_API __attribute__ ((visibility ("default")))
#else
#define LETHER_API
#endif

#define LETHER_D 64
#define LETHER_Q INT64_C (8796093022933)
/* bits of a coefficient in [0, q): q is just above 2^43 */
#define LETHER_COEFF_BITS 44
/* polynomials in a secret key and in the c of an encryption */
#define LETHER_M 28
/* polynomials in a public key and in the randomness r */
#define LETHER_N 25
/* the largest number of fresh ciphertexts whose sum decrypts */
#define LETHER_T 23
/* bits of an amount */
#define LETHER_K 32
/* parts of a Send (sender, destination, issuer) and of a refresh (holder,
   issuer) */
#define LETHER_SEND_PARTS 3
#define LETHER_REFRESH_PARTS 2
/* the infinity-norm bounds on revealed randomness (Convert, two parts):
   (r, e_u) within BETA0 and each y_i within BETA1 (c2-rel-data.sage) */
#define LETHER_CONVERT_BETA0 INT64_C (932840)
#define LETHER_CONVERT_BETA1 INT64_C (119403585)
/* the largest proof the verifiers read; every proof of the C2 relations
   measured is at most 40,190 bytes */
#define LETHER_MAX_PROOF_BYTES 49152

/* The public statement of a proof. Each relation reads the fields its
   comment in the list below names and ignores the others. */
typedef struct
{
  const uint8_t *ctx;   /* 32 bytes: the transaction context hash */
  const int64_t *key;   /* LETHER_N: the prover's public key */
  const int64_t *keys;  /* parts x LETHER_N: the key of each part */
  const int64_t *c;     /* LETHER_M: the c of the encryption */
  const int64_t *parts; /* parts: the v of each part */
  const int64_t *dec_u; /* LETHER_M: u of the ciphertext of the balance */
  const int64_t *dec_v; /* 1: v of that ciphertext */
  const int64_t *msg;   /* 1: a message (ConvertBack, Clawback) */
} lether_statement;

/* Columns of a relation's witness, for a prover. */
typedef struct
{
  unsigned int nrows, ncols, parts;
  unsigned int sk_col, mp_col, binh_col, binm_col, bal_col;
  unsigned int length_h, length_m;
} lether_layout;

/* Each relation: verify returns 1 when the proof of len bytes holds for the
   statement and is exactly len bytes long, else 0. prove writes a proof of
   at most LETHER_MAX_PROOF_BYTES bytes for the witness (layout() columns,
   ncols polynomials) with the 32 coins, and returns 1, or 0 on a bad
   input. The relations and the statement fields they read:
     send         ctx key keys(3) c parts(3) dec_u dec_v
                  dec is the sender's spending; spending plus part 0 is a
                  balance of 32 bits, and the parts encrypt -m, m, m
     refresh      ctx key keys(2) c parts(2) dec_u dec_v
                  dec is spending plus inbox; the parts encrypt its balance
                  as a balance message (t on every coefficient)
     convertback  ctx key dec_u dec_v msg
                  dec is the spending; (dec_u, dec_v - DELTA msg) holds a
                  balance of 32 bits
     clawback     ctx key dec_u dec_v msg
                  dec decrypts to msg under the secret of key
     register     ctx key
                  key is A^T s + e with s and e binary, as exact equations
                  over R_q; the witness is s (LETHER_M polynomials, at
                  sk_col) and then e (LETHER_N) */
#define LETHER_RELATION(name)                                                 \
  LETHER_API int lether_##name##_verify (const lether_statement *st,          \
                                         const uint8_t *proof, size_t len);   \
  LETHER_API int lether_##name##_prove (const lether_statement *st,           \
                                        const int64_t *witness,               \
                                        const uint8_t coins[32],              \
                                        uint8_t *proof, size_t *len);         \
  LETHER_API const lether_layout *lether_##name##_layout (void);

LETHER_RELATION (send)
LETHER_RELATION (refresh)
LETHER_RELATION (convertback)
LETHER_RELATION (clawback)
LETHER_RELATION (register)

#undef LETHER_RELATION

/* One encryption of msg to nparts keys with the given randomness:
   c = A r + e_u and v_i = <keys_i, r> + y_i + DELTA msg, each reduced to
   [0, q). r is LETHER_N, eu LETHER_M and y nparts polynomials. */
LETHER_API void lether_encrypt (const int64_t *keys, unsigned int nparts,
                                const int64_t *r, const int64_t *eu,
                                const int64_t *y, const int64_t *msg,
                                int64_t *c, int64_t *v);

/* The public key of a secret (s, e): pk = A^T s + e, reduced to [0, q).
   s is LETHER_M and e LETHER_N polynomials. */
LETHER_API void lether_public_key (const int64_t *s, const int64_t *e,
                                   int64_t *pk);

/* round(q / (2t + 2)) */
LETHER_API int64_t lether_delta (void);

#ifdef __cplusplus
}
#endif

#endif /* LETHER_H */
