/* lether-rel.c: one C2 relation behind the lether.h API.
 *
 * The library (src/lazer.c, every source in one unit) is compiled with the
 * relation's params.h, so this file is compiled once per relation, with
 *   LETHER_PARAMS_H  the relation's params.h (demos/<relation>-q43)
 *   LETHER_DATA_H    xrpld/stub-data.h (the library reads no demo data)
 *   LETHER_REL       the relation's name in the API (send, refresh, ...)
 * and with every symbol hidden. CMakeLists.txt then turns the hidden symbols
 * of each relation's object into local ones, so that the five copies of the
 * library link into one program. The statement is laid out as
 * tools/c2c/relbench.c lays it out, from the API's inputs.
 */
#include "../src/lazer.c"

#include "lether-internal.h"
#include "lether.h"

#ifndef REL_HAS_ENC /* the Send layout (c2-send-codegen.sage) */
#define REL_HAS_ENC 1
#define REL_HAS_MP 1
#define REL_ENC_BAL 0
#define REL_HAS_DEC 1
#define REL_HAS_BINM 1
#define REL_HAS_RANGE 1
#define REL_SK_COL (REL_NUM_N)
#define REL_MP_COL (REL_NUM_N + REL_NUM_M)
#define REL_BINH_COL (REL_MP_COL + 1)
#define REL_BINM_COL (REL_BINH_COL + REL_LENGTH_H)
#define REL_BAL_COL (REL_BINM_COL + REL_LENGTH_M)
#define REL_NFIXED (2 * REL_NUM_N + REL_NUM_M)
#endif

#ifndef REL_HAS_KEY_EQ /* every relation before C2.4's register */
#define REL_HAS_KEY_EQ 0
#endif

#if REL_NUM_M != LETHER_M || REL_NUM_N != LETHER_N || REL_EVAL_T != LETHER_T  \
    || REL_Q != LETHER_Q
#error "the relation's parameters differ from lether.h"
#endif

/* Clawback's decryption is to a public message: its constant term sf is
   DELTA msg - HALF. Every other relation with a decryption has -HALF. */
#define REL_SF_FROM_MSG (REL_HAS_DEC && !REL_HAS_BINM)

#define LETHER_CAT2(a, b) lether_##a##_##b
#define LETHER_CAT(a, b) LETHER_CAT2 (a, b)
#define LETHER_FN(x) LETHER_CAT (LETHER_REL, x)

/* The decryption statement that lin-proofs.c reads. */
polymat_t barC;
polyvec_t bar_ct, delat_h, delat_m;
poly_t sf_elem;

static int rel_ready;
static int_t rel_qint;
static polyring_t rel_ring;
static polymat_t rel_stmtA;
static polyvec_t rel_stmtT;
static lin_verifier_store_t rel_store;
static const uint8_t rel_ppseed[32] = { 0 };
static int64_t *rel_scratch;

static const lether_layout rel_layout
    = { REL_NROWS,    REL_NCOLS,    REL_NUM_REC,    REL_SK_COL,  REL_MP_COL,
        REL_BINH_COL, REL_BINM_COL, REL_BAL_COL, REL_LENGTH_H, REL_LENGTH_M };

/* n polynomials of src reduced to centred values in dst */
static void
rel_reduce (int64_t *dst, const int64_t *src, size_t npolys)
{
  for (size_t i = 0; i < npolys * LETHER_D; i++)
    dst[i] = lether_centre (src[i]);
}

static int
rel_init (void)
{
  polymat_t sm;
  const int64_t delta = lether_delta ();

  if (rel_ready)
    return 1;

  /* the decryption constants have the lengths the codegen assumed */
#if REL_HAS_DEC
  if ((1LL << (REL_LENGTH_H - 1)) >= delta || delta > (1LL << REL_LENGTH_H))
    return 0;
#endif

  lazer_init ();
  int_alloc (rel_qint, 1);
  int_set_i64 (rel_qint, LETHER_Q);
  {
    POLYRING_T (r, rel_qint, LETHER_D);
    memcpy (rel_ring, r, sizeof (rel_ring));
  }

  /* room for the statement rows, and for A^T (LETHER_N rows) */
  rel_scratch = malloc (sizeof (int64_t) * LETHER_D
                        * (size_t)(REL_NROWS > LETHER_N ? REL_NROWS : LETHER_N)
                        * (REL_NUM_N > REL_NUM_M ? REL_NUM_N : REL_NUM_M));
  if (rel_scratch == NULL)
    return 0;

  polymat_alloc (barC, rel_ring, 1, LETHER_M);
  polyvec_alloc (bar_ct, rel_ring, 1);
  poly_alloc (sf_elem, rel_ring);
  polyvec_alloc (delat_h, rel_ring, REL_LENGTH_H > 0 ? REL_LENGTH_H : 1);
  polyvec_alloc (delat_m, rel_ring, REL_LENGTH_M > 0 ? REL_LENGTH_M : 1);

  /* the rows of the statement that depend on no transaction */
  polymat_alloc (rel_stmtA, rel_ring, REL_NROWS, REL_NCOLS);
  polyvec_alloc (rel_stmtT, rel_ring, REL_NROWS);
  polymat_set_zero (rel_stmtA);
#if REL_HAS_ENC
  /* rows Id (n) | A (m) | A^T (n) | the parts (N) */
  polymat_get_submat (sm, rel_stmtA, 0, 0, LETHER_N, LETHER_N, 1, 1);
  polymat_set_one (sm);
  polymat_get_submat (sm, rel_stmtA, LETHER_N, 0, LETHER_M, LETHER_N, 1, 1);
  polymat_set_i64 (sm, lether_pp_A);
  lether_transpose_A (rel_scratch);
  polymat_get_submat (sm, rel_stmtA, LETHER_N + LETHER_M, REL_SK_COL, LETHER_N,
                      LETHER_M, 1, 1);
  polymat_set_i64 (sm, rel_scratch);
  for (unsigned int i = 0; i < REL_NUM_REC; i++)
    {
      int64_t coeff[LETHER_D] = { 0 };
#if REL_HAS_MP
      /* Send: the sender's part carries -m, the others +m */
      coeff[0] = lether_centre (i == 0 ? -delta : delta);
      polymat_get_submat (sm, rel_stmtA, 2 * LETHER_N + LETHER_M + i, REL_MP_COL,
                          1, 1, 1, 1);
#else
      /* refresh: each part carries the balance bits */
      coeff[0] = lether_centre (delta);
      polymat_get_submat (sm, rel_stmtA, 2 * LETHER_N + LETHER_M + i, REL_BAL_COL,
                          1, 1, 1, 1);
#endif
      polymat_set_i64 (sm, coeff);
    }
#elif REL_HAS_KEY_EQ
  /* no statement rows: the key equations [A^T | I](s; e) = pk are exact
     (REL_KEY_EXACT) and read A^T and pk from here */
  /* on the proof's ring: the equations multiply them in CRT form */
  polymat_alloc (lether_keyAT, paramsTP->tbox_params->tbox->ring, LETHER_N,
                 LETHER_M);
  polyvec_alloc (lether_keyPk, paramsTP->tbox_params->tbox->ring, LETHER_N);
  lether_transpose_A (rel_scratch);
  polymat_set_i64 (lether_keyAT, rel_scratch);
#else
  /* rows A^T (n) */
  lether_transpose_A (rel_scratch);
  polymat_get_submat (sm, rel_stmtA, 0, REL_SK_COL, LETHER_N, LETHER_M, 1, 1);
  polymat_set_i64 (sm, rel_scratch);
#endif

  lin_verifier_store_init (rel_store, rel_ppseed, paramsTP, rel_stmtA, REL_NFIXED);
  rel_ready = 1;
  return 1;
}

/* Fill the statement (rel_stmtA, rel_stmtT, the decryption statement and the
   context) from st. */
static void
rel_set_statement (const lether_statement *st)
{
  polymat_t sm;
  polyvec_t sub;
  const int64_t delta = lether_delta ();
  const int64_t half = lether_half ();
  int64_t poly[LETHER_D];

  memcpy (lether_ctx, st->ctx, 32);
  polyvec_set_zero (rel_stmtT);

#if REL_HAS_ENC
  rel_reduce (rel_scratch, st->keys, (size_t)REL_NUM_REC * LETHER_N);
  polymat_get_submat (sm, rel_stmtA, 2 * LETHER_N + LETHER_M, 0, REL_NUM_REC,
                      LETHER_N, 1, 1);
  polymat_set_i64 (sm, rel_scratch);

  rel_reduce (rel_scratch, st->c, LETHER_M);
  polyvec_get_subvec (sub, rel_stmtT, LETHER_N, LETHER_M, 1);
  polyvec_set_coeffvec_i64 (sub, rel_scratch);
  rel_reduce (rel_scratch, st->key, LETHER_N);
  polyvec_get_subvec (sub, rel_stmtT, LETHER_N + LETHER_M, LETHER_N, 1);
  polyvec_set_coeffvec_i64 (sub, rel_scratch);
  for (unsigned int i = 0; i < REL_NUM_REC; i++)
    for (unsigned int k = 0; k < LETHER_D; k++)
      {
        int64_t v = lether_centre (st->parts[i * LETHER_D + k]);
#if REL_ENC_BAL
        /* the shift of a balance message moves to the target */
        v = lether_centre (v - (LETHER_T * delta) % LETHER_Q);
#endif
        rel_scratch[i * LETHER_D + k] = v;
      }
  polyvec_get_subvec (sub, rel_stmtT, 2 * LETHER_N + LETHER_M, REL_NUM_REC, 1);
  polyvec_set_coeffvec_i64 (sub, rel_scratch);
#elif REL_HAS_KEY_EQ
  rel_reduce (rel_scratch, st->key, LETHER_N);
  polyvec_set_coeffvec_i64 (lether_keyPk, rel_scratch);
#else
  rel_reduce (rel_scratch, st->key, LETHER_N);
  polyvec_get_subvec (sub, rel_stmtT, 0, LETHER_N, 1);
  polyvec_set_coeffvec_i64 (sub, rel_scratch);
#endif
  polyvec_neg_self (rel_stmtT);

  /* the decryption statement:
     <barC, sk> + bar_ct + sum delta_h bin_h + sum delta_m bin_m + sf = 0 */
  polymat_set_zero (barC);
  polyvec_set_zero (bar_ct);
  poly_set_zero (sf_elem);
  polyvec_set_zero (delat_h);
  polyvec_set_zero (delat_m);
#if REL_HAS_DEC
  {
    int64_t u[LETHER_M * LETHER_D], v[LETHER_D];
    for (unsigned int i = 0; i < LETHER_M * LETHER_D; i++)
      u[i] = lether_centre (st->dec_u[i]);
    for (unsigned int k = 0; k < LETHER_D; k++)
      v[k] = lether_centre (st->dec_v[k]);
#if REL_HAS_MP
    /* Send: the sender's balance after is its spending plus its part */
    for (unsigned int i = 0; i < LETHER_M * LETHER_D; i++)
      u[i] = lether_centre (u[i] + lether_centre (st->c[i]));
    for (unsigned int k = 0; k < LETHER_D; k++)
      v[k] = lether_centre (v[k] + lether_centre (st->parts[k]));
#elif REL_HAS_BINM && !REL_HAS_ENC
    /* ConvertBack: the spending less the public amount */
    for (unsigned int k = 0; k < LETHER_D; k++)
      v[k] = lether_centre (v[k] - lether_mulmod (delta, st->msg[k]));
#endif
    polymat_set_i64 (barC, u);
    for (unsigned int k = 0; k < LETHER_D; k++)
      poly[k] = lether_centre (-v[k]);
    polyvec_set_coeffvec_i64 (bar_ct, poly);
  }
  for (unsigned int j = 0; j < REL_LENGTH_H; j++)
    {
      memset (poly, 0, sizeof (poly));
      poly[0] = j + 1 < REL_LENGTH_H ? (1LL << j)
                                     : delta - (1LL << (REL_LENGTH_H - 1));
      poly_set_coeffvec_i64 (polyvec_get_elem (delat_h, j), poly);
    }
  for (unsigned int k = 0; k < LETHER_D; k++)
    poly[k] = REL_SF_FROM_MSG
                  ? lether_centre (lether_mulmod (delta, st->msg[k]) - half)
                  : lether_centre (-half);
  poly_set_coeffvec_i64 (sf_elem, poly);
#endif
#if REL_HAS_BINM
  for (unsigned int j = 0; j < REL_LENGTH_M; j++)
    {
      const int64_t w = j + 1 < REL_LENGTH_M
                            ? (1LL << j)
                            : (2 * LETHER_T + 1) - (1LL << (REL_LENGTH_M - 1));
      memset (poly, 0, sizeof (poly));
      poly[0] = lether_centre (lether_mulmod (w, delta));
      poly_set_coeffvec_i64 (polyvec_get_elem (delat_m, j), poly);
    }
#endif
}

LETHER_API const lether_layout *
LETHER_FN (layout) (void)
{
  return &rel_layout;
}

LETHER_API int
LETHER_FN (verify) (const lether_statement *st, const uint8_t *proof,
                    size_t len)
{
  lin_verifier_state_t verifier;
  uint8_t *buf;
  size_t decoded = 0;
  int accept;

  if (st == NULL || proof == NULL || len == 0 || len > LETHER_MAX_PROOF_BYTES)
    return 0;
  if (!rel_init ())
    return 0;

  /* The decoder reads the proof without its length. A run of one value in
     its unary codes ends inside the 0x55 padding, so the decoder stays
     within len + LETHER_MAX_PROOF_BYTES; the length it read must be len. */
  buf = malloc (len + LETHER_MAX_PROOF_BYTES);
  if (buf == NULL)
    return 0;
  memcpy (buf, proof, len);
  memset (buf + len, 0x55, LETHER_MAX_PROOF_BYTES);

  rel_set_statement (st);
  lin_verifier_init_store (verifier, rel_store);
  lin_verifier_set_statement (verifier, rel_stmtA, rel_stmtT);
  accept = lin_verifier_verify (verifier, buf, &decoded);
  lin_verifier_clear (verifier);
  free (buf);
  return accept == 1 && decoded == len;
}

LETHER_API int
LETHER_FN (prove) (const lether_statement *st, const int64_t *witness,
                   const uint8_t coins[32], uint8_t *proof, size_t *len)
{
  lin_prover_state_t prover;
  polyvec_t s;

  if (st == NULL || witness == NULL || coins == NULL || proof == NULL
      || len == NULL)
    return 0;
  if (!rel_init ())
    return 0;

  rel_set_statement (st);
  polyvec_alloc (s, rel_ring, REL_NCOLS);
  polyvec_set_coeffvec_i64 (s, witness);
  lin_prover_init (prover, rel_ppseed, paramsTP);
  lin_prover_set_statement (prover, rel_stmtA, rel_stmtT);
  lin_prover_set_witness (prover, s);
  lin_prover_prove (prover, proof, len, coins);
  lin_prover_clear (prover);
  polyvec_free (s);
  return *len <= LETHER_MAX_PROOF_BYTES;
}
