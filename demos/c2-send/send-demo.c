/* C2 (c2-port): demo of the Send relation without a ring and without a tag
 * (scripts/c2-send-codegen.sage). Built once per relation directory, which
 * holds its params.h and data.h (tools/build-rel.sh).
 *
 * Usage: send-demo [runs]
 * Proves and verifies `runs` times (default 10), prints each run and the
 * median and range, then runs three checks that must be refused: another
 * context hash, another balance ciphertext, another Send part.
 */
#include "data.h"
#include "lazer.h"
#include "params.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

const int num_rec = REL_NUM_REC;
const int num_m = REL_NUM_M;
const int num_n = REL_NUM_N;
const int length2 = REL_LENGTH_H;
const int length = REL_LENGTH_M;
const int64_t mod = REL_Q;

polymat_t barC;
polyvec_t bar_ct, delat_h, delat_m;
poly_t sf_elem;
extern uint8_t lether_ctx[32];

static size_t
prover (uint8_t *proof, polyvec_t s, polymat_t A, polyvec_t t,
        const uint8_t pp[32])
{
  size_t len = 0;
  lin_prover_state_t prover;
  lin_prover_init (prover, pp, paramsTP);
  lin_prover_set_statement (prover, A, t);
  lin_prover_set_witness (prover, s);
  lin_prover_prove (prover, proof, &len, NULL);
  lin_prover_clear (prover);
  return len;
}

static int
verifier (const uint8_t *proof, polymat_t A, polyvec_t t, const uint8_t pp[32])
{
  lin_verifier_state_t verifier;
  lin_verifier_init (verifier, pp, paramsTP);
  lin_verifier_set_statement (verifier, A, t);
  int accept = lin_verifier_verify (verifier, proof, NULL);
  lin_verifier_clear (verifier);
  return accept;
}

static double
now (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}

static int
cmp_double (const void *a, const void *b)
{
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

static double
median (double *v, int n)
{
  double tmp[1024];
  memcpy (tmp, v, n * sizeof (double));
  qsort (tmp, n, sizeof (double), cmp_double);
  return n % 2 ? tmp[n / 2] : 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]);
}

static void
range (double *v, int n, double *lo, double *hi)
{
  *lo = *hi = v[0];
  for (int i = 1; i < n; i++)
    {
      if (v[i] < *lo)
        *lo = v[i];
      if (v[i] > *hi)
        *hi = v[i];
    }
}

int
main (int argc, char **argv)
{
  int runs = argc > 1 ? atoi (argv[1]) : 10;
  if (runs < 1 || runs > 1024)
    runs = 10;

  lazer_init ();

  const int deg = 64;
  INT_T (p, 1);
  int_set_i64 (p, mod);
  POLYRING_T (Rp, p, deg);
  const uint8_t pp[32] = { 0 };

  const int nrows = num_n + num_m + num_n + num_rec;
  const int ncols = num_n + num_m + 1 + length2 + length + 1;
  const int sk_col = num_n, mp_col = num_n + num_m;
  const int binh_col = mp_col + 1, binm_col = binh_col + length2;
  const int bal_col = binm_col + length;

  polymat_t A, Id, A1, A1T, B1, SD;
  polyvec_t s, t, sub;

  polymat_alloc (A, Rp, nrows, ncols);
  polyvec_alloc (s, Rp, ncols);
  polyvec_alloc (t, Rp, nrows);

  /* decryption statement and constants */
  polymat_alloc (barC, Rp, 1, num_m);
  polymat_set_i64 (barC, barC_);
  polyvec_alloc (bar_ct, Rp, 1);
  polyvec_set_coeffvec_i64 (bar_ct, bar_minus_ct_);
  polyvec_alloc (delat_h, Rp, length2);
  polyvec_set_coeffvec_i64 (delat_h, delta_h_);
  polyvec_alloc (delat_m, Rp, length);
  polyvec_set_coeffvec_i64 (delat_m, delta_factor_m_);
  poly_alloc (sf_elem, Rp);
  poly_set_coeffvec_i64 (sf_elem, sf_);

  /* context hash of the transaction (the demo uses a fixed value) */
  for (int i = 0; i < 32; i++)
    lether_ctx[i] = (uint8_t)(0xC2 ^ i);

  printf ("relation: Send without ring, N=%d, t=%d, rows=%d, cols=%d\n",
          num_rec, REL_EVAL_T, nrows, ncols);

  polymat_set_zero (A);
  polymat_get_submat (Id, A, 0, 0, num_n, num_n, 1, 1);
  polymat_set_one (Id);
  polymat_get_submat (A1, A, num_n, 0, num_m, num_n, 1, 1);
  polymat_set_i64 (A1, A_);
  polymat_get_submat (A1T, A, num_n + num_m, sk_col, num_n, num_m, 1, 1);
  polymat_set_i64 (A1T, AT_);
  polymat_get_submat (B1, A, 2 * num_n + num_m, 0, num_rec, num_n, 1, 1);
  polymat_set_i64 (B1, B_);
  polymat_get_submat (SD, A, 2 * num_n + num_m, mp_col, num_rec, 1, 1, 1);
  polymat_set_i64 (SD, sigdelta_);

  polyvec_get_subvec (sub, s, 0, num_n, 1);
  polyvec_set_coeffvec_i64 (sub, s_);
  polyvec_get_subvec (sub, s, sk_col, num_m, 1);
  polyvec_set_coeffvec_i64 (sub, sks_);
  polyvec_get_subvec (sub, s, mp_col, 1, 1);
  polyvec_set_coeffvec_i64 (sub, mp_);
  polyvec_get_subvec (sub, s, binh_col, length2, 1);
  polyvec_set_coeffvec_i64 (sub, bin_h_);
  polyvec_get_subvec (sub, s, binm_col, length, 1);
  polyvec_set_coeffvec_i64 (sub, bin_m_);
  polyvec_get_subvec (sub, s, bal_col, 1, 1);
  polyvec_set_coeffvec_i64 (sub, bin_bal_);

  polyvec_set_zero (t);
  polyvec_get_subvec (sub, t, num_n, num_m, 1);
  polyvec_set_coeffvec_i64 (sub, t_);
  polyvec_get_subvec (sub, t, num_n + num_m, num_n, 1);
  polyvec_set_coeffvec_i64 (sub, pk_);
  polyvec_get_subvec (sub, t, 2 * num_n + num_m, num_rec, 1);
  polyvec_set_coeffvec_i64 (sub, ct_);
  polyvec_neg_self (t);

  static uint8_t proof[500000];
  double tp[1024], tv[1024], sz[1024];
  int ok = 1;

  for (int r = 0; r < runs; r++)
    {
      double t0 = now ();
      size_t len = prover (proof, s, A, t, pp);
      double t1 = now ();
      int acc = verifier (proof, A, t, pp);
      double t2 = now ();
      tp[r] = t1 - t0;
      tv[r] = t2 - t1;
      sz[r] = (double)len;
      ok &= acc;
      printf ("run %d: proof %zu B, prove %.6f s, verify %.6f s, %s\n", r + 1,
              len, tp[r], tv[r], acc ? "accept" : "REJECT");
    }

  double lo, hi;
  printf ("summary over %d runs:\n", runs);
  range (sz, runs, &lo, &hi);
  printf ("  proof  median %.0f B (%.0f to %.0f)\n", median (sz, runs), lo, hi);
  range (tp, runs, &lo, &hi);
  printf ("  prove  median %.6f s (%.6f to %.6f)\n", median (tp, runs), lo, hi);
  range (tv, runs, &lo, &hi);
  printf ("  verify median %.6f s (%.6f to %.6f)\n", median (tv, runs), lo, hi);
  printf ("  all runs accepted: %s\n", ok ? "yes" : "NO");

  /* checks that must be refused; the last proof is reused */
  size_t len = prover (proof, s, A, t, pp);
  (void)len;
  int acc;
  INT_T (one, 1);
  int_set_i64 (one, 1);

  lether_ctx[0] ^= 1;
  acc = verifier (proof, A, t, pp);
  printf ("check: other context hash: %s\n", acc ? "ACCEPTED (bad)" : "refused");
  lether_ctx[0] ^= 1;

  poly_ptr bc = polymat_get_elem (barC, 0, 0);
  int_ptr cf = poly_get_coeff (bc, 3);
  int_add (cf, cf, one);
  acc = verifier (proof, A, t, pp);
  printf ("check: other balance ciphertext: %s\n", acc ? "ACCEPTED (bad)" : "refused");
  int_sub (cf, cf, one);

  poly_ptr ctp = polyvec_get_elem (t, 2 * num_n + num_m + num_rec - 1);
  cf = poly_get_coeff (ctp, 5);
  int_add (cf, cf, one);
  acc = verifier (proof, A, t, pp);
  printf ("check: other Send part: %s\n", acc ? "ACCEPTED (bad)" : "refused");
  int_sub (cf, cf, one);

  acc = verifier (proof, A, t, pp);
  printf ("check: unchanged statement again: %s\n", acc ? "accept" : "REJECT");

  polymat_free (A);
  polyvec_free (s);
  polyvec_free (t);
  return ok ? 0 : 1;
}
