/* C2.1c-2 (c2-port): the Convert recompute (plan change 6). Convert's
 * amount is public, so the holder reveals the encryption randomness
 * (r, e_u, y_1..y_N) and the validator recomputes the ciphertext
 *   c   = A r + e_u
 *   c_i = <b_i, r> + y_i + [q/(2t+2)] a          (a: the amount's bits)
 * and checks that the randomness is short, at Lether's bounds:
 *   ||(r, e_u)||_inf <= beta0,  ||y_i||_inf <= beta1.
 * beta0, beta1 and the test data come from c2-rel-data.sage convert.
 *
 * Build: cc -O3 -I. -o convert-check convert-check.c
 * convert-check test          the accept and refuse cases
 * convert-check time <runs>   time of one check: median and range
 */
#include "data.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define D 64
#ifdef CONV_M /* from data.h (c2-rel-data.sage) */
#define M CONV_M
#define N_ CONV_NR
#define Q CONV_Q
#else
#define M 30
#define N_ 26
#define Q 70368744177829LL
#endif

typedef int64_t poly[D];

static int64_t
modq (__int128 v)
{
  int64_t r = (int64_t)(v % Q);
  return r < 0 ? r + Q : r;
}

/* acc += a * b in Z[x]/(x^d + 1), no reduction */
static void
mul_acc (__int128 acc[D], const int64_t *a, const int64_t *b)
{
  for (int i = 0; i < D; i++)
    {
      if (a[i] == 0)
        continue;
      for (int j = 0; j < D; j++)
        {
          __int128 p = (__int128)a[i] * b[j];
          if (i + j < D)
            acc[i + j] += p;
          else
            acc[i + j - D] -= p;
        }
    }
}

static int
inf_ok (const int64_t *v, size_t n, int64_t bound)
{
  for (size_t i = 0; i < n; i++)
    if (v[i] > bound || v[i] < -bound)
      return 0;
  return 1;
}

/* the ciphertext that (r, e_u, y, amount) gives; r, e_u, y must be short
   (the products stay in __int128) */
static void
encrypt_with (int64_t *c, int64_t *ct, const int64_t *A, const int64_t *B, const int64_t *r,
              const int64_t *eu, const int64_t *y, const int64_t *amount, int nrec)
{
  __int128 acc[D];
  for (int i = 0; i < M; i++)
    {
      for (int k = 0; k < D; k++)
        acc[k] = eu[i * D + k];
      for (int j = 0; j < N_; j++)
        mul_acc (acc, &A[(i * N_ + j) * D], &r[j * D]);
      for (int k = 0; k < D; k++)
        c[i * D + k] = modq (acc[k]);
    }
  for (int i = 0; i < nrec; i++)
    {
      for (int k = 0; k < D; k++)
        acc[k] = (__int128)y[i * D + k] + (__int128)CONV_DELTA * amount[k];
      for (int j = 0; j < N_; j++)
        mul_acc (acc, &B[(i * N_ + j) * D], &r[j * D]);
      for (int k = 0; k < D; k++)
        ct[i * D + k] = modq (acc[k]);
    }
}

/* The validator's check: 1 accept, 0 refuse. The amount is given as its
   bits (the coefficients of a, each 0 or 1, the high slots 0). */
static int
convert_check (const int64_t *A, const int64_t *B, const int64_t *c, const int64_t *ct,
               const int64_t *amount, const int64_t *r, const int64_t *eu, const int64_t *y,
               int nrec)
{
  static int64_t c2[M * D], ct2[8 * D];
  for (int k = 0; k < D; k++)
    if (amount[k] != 0 && amount[k] != 1)
      return 0;
  /* the norm checks first: they also keep the products in __int128 */
  if (!inf_ok (r, N_ * D, CONV_BETA0) || !inf_ok (eu, M * D, CONV_BETA0))
    return 0;
  if (!inf_ok (y, (size_t)nrec * D, CONV_BETA1))
    return 0;
  encrypt_with (c2, ct2, A, B, r, eu, y, amount, nrec);
  for (int i = 0; i < M * D; i++)
    if (c2[i] != modq (c[i]))
      return 0;
  for (int i = 0; i < nrec * D; i++)
    if (ct2[i] != modq (ct[i]))
      return 0;
  return 1;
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

/* one case: modify a copy of the randomness, re-encrypt with it when
   `consistent` (a prover that lies only about the size), check */
static int pass_count, case_count;

static void
run_case (const char *name, int expect, int which, int idx, int64_t val, int consistent,
          int flip_amount, int flip_ct)
{
  static int64_t r[N_ * D], eu[M * D], y[CONV_N * D], c[M * D], ct[CONV_N * D], am[D];
  memcpy (r, r_, sizeof r);
  memcpy (eu, eu_, sizeof eu);
  memcpy (y, y_, sizeof y);
  memcpy (c, c_, sizeof c);
  memcpy (ct, ct_, sizeof ct);
  memcpy (am, amount_bits_, sizeof am);
  if (which == 1) r[idx] = val;
  if (which == 2) eu[idx] = val;
  if (which == 3) y[idx] = val;
  if (consistent && which)
    encrypt_with (c, ct, A_, B_, r, eu, y, am, CONV_N);
  if (flip_amount)
    am[0] ^= 1;
  if (flip_ct)
    ct[CONV_N * D - 1] += 1;
  int got = convert_check (A_, B_, c, ct, am, r, eu, y, CONV_N);
  int ok = got == expect;
  pass_count += ok;
  case_count++;
  printf ("convert: %-55s %s (expected %s): %s\n", name, got ? "accept" : "refuse",
          expect ? "accept" : "refuse", ok ? "pass" : "FAIL");
}

int
main (int argc, char **argv)
{
  if (argc > 1 && !strcmp (argv[1], "time"))
    {
      int n = argc > 2 ? atoi (argv[2]) : 10;
      double tv[1024];
      int ok = 1;
      if (n > 1024) n = 1024;
      for (int i = 0; i < n; i++)
        {
          double t0 = now ();
          ok &= convert_check (A_, B_, c_, ct_, amount_bits_, r_, eu_, y_, CONV_N);
          tv[i] = now () - t0;
        }
      qsort (tv, n, sizeof (double), cmp_double);
      printf ("convert check median %.3f ms (range %.3f to %.3f), %d runs, all accepted: %s\n",
              tv[n / 2] * 1e3, tv[0] * 1e3, tv[n - 1] * 1e3, n, ok ? "yes" : "NO");
      return ok ? 0 : 1;
    }

  printf ("convert: beta0 %lld, beta1 %lld, N %d\n", (long long)CONV_BETA0, (long long)CONV_BETA1, CONV_N);
  run_case ("honest randomness", 1, 0, 0, 0, 0, 0, 0);
  run_case ("wrong amount (bit 0 flipped)", 0, 0, 0, 0, 0, 1, 0);
  run_case ("other ciphertext (one coefficient of c_N)", 0, 0, 0, 0, 0, 0, 1);
  run_case ("r coefficient = beta0, ciphertext made with it", 1, 1, 5, CONV_BETA0, 1, 0, 0);
  run_case ("r coefficient = beta0 + 1, ciphertext made with it", 0, 1, 5, CONV_BETA0 + 1, 1, 0, 0);
  run_case ("r coefficient = -(beta0 + 1), ciphertext made with it", 0, 1, 7, -(CONV_BETA0 + 1), 1, 0, 0);
  run_case ("e_u coefficient = beta0 + 1, ciphertext made with it", 0, 2, 9, CONV_BETA0 + 1, 1, 0, 0);
  run_case ("y_N coefficient = beta1, ciphertext made with it", 1, 3, (CONV_N - 1) * D + 3, CONV_BETA1, 1, 0, 0);
  run_case ("y_N coefficient = beta1 + 1, ciphertext made with it", 0, 3, (CONV_N - 1) * D + 3, CONV_BETA1 + 1, 1, 0, 0);
  run_case ("y_1 coefficient = q/2 (a large noise), ciphertext made with it", 0, 3, 11, Q / 2, 1, 0, 0);
  printf ("convert: %d of %d cases pass\n", pass_count, case_count);
  return pass_count == case_count ? 0 : 1;
}
