/* selftest.c: one relation of the lether.h API against the port's own
 * fixed-coins proof set (tools/c2c/relbench.c gen).
 *
 * Compiled once per relation with LETHER_REL (its API name), LETHER_REL_ID
 * (1 send, 2 refresh, 3 convertback, 4 clawback, 5 register) and the
 * relation's data.h on the include path; linked against liblether.a only.
 *
 * selftest gen <proof dir> <n>
 *   writes n proofs made with their coins (coins_of) to the directory
 * selftest <proof dir> <n>
 *   every stored proof verifies through the API with its statement given in
 *   [0, q); each proof made again with its coins has the same bytes; the
 *   bad sets are refused: another statement, a changed proof, a proof of
 *   another length. Exit 0 when every check holds.
 */
#include "data.h"
#include "lether.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAT2(a, b) lether_##a##_##b
#define CAT(a, b) CAT2 (a, b)
#define FN(x) CAT (LETHER_REL, x)

#define POLYS(arr) (sizeof (arr) / sizeof ((arr)[0]) / LETHER_D)

static int failures;

static void
check (int ok, const char *what)
{
  printf ("%s: %s\n", ok ? "pass" : "FAIL", what);
  failures += !ok;
}

static int64_t
modq (int64_t x)
{
  int64_t r = x % LETHER_Q;
  return r < 0 ? r + LETHER_Q : r;
}

/* n coefficients of src in [0, q) */
static int64_t *
in_range (const int64_t *src, size_t n)
{
  int64_t *out = malloc (sizeof (int64_t) * n);
  for (size_t i = 0; i < n; i++)
    out[i] = modq (src[i]);
  return out;
}

static void
coins_of (uint8_t coins[32], int i)
{
  for (int j = 0; j < 32; j++)
    coins[j] = (uint8_t)(0x5A ^ (i * 37) ^ (j * 11) ^ (i >> 8));
}

static uint8_t *
load (const char *dir, int i, size_t *len)
{
  char fn[1024];
  snprintf (fn, sizeof fn, "%s/proof-%03d.bin", dir, i);
  FILE *f = fopen (fn, "rb");
  if (f == NULL)
    {
      fprintf (stderr, "cannot open %s\n", fn);
      exit (2);
    }
  uint8_t *buf = malloc (LETHER_MAX_PROOF_BYTES * 2);
  *len = fread (buf, 1, LETHER_MAX_PROOF_BYTES * 2, f);
  fclose (f);
  return buf;
}

static uint8_t ctx[32];
static lether_statement st;
static int64_t *witness;
static int64_t *dec_u, *dec_v, *msg, *keys, *parts;

static void
put (const int64_t *src, size_t npolys, unsigned int col)
{
  memcpy (&witness[(size_t)col * LETHER_D], src,
          sizeof (int64_t) * LETHER_D * npolys);
}

/* the statement and witness from data.h, as the ledger gives them */
static void
setup (void)
{
  const lether_layout *lay = FN (layout) ();
  const int64_t delta = lether_delta ();

  for (int i = 0; i < 32; i++)
    ctx[i] = (uint8_t)(0xC2 ^ i);
  witness = calloc ((size_t)lay->ncols * LETHER_D, sizeof (int64_t));
  st.ctx = ctx;
  st.key = in_range (pk_, POLYS (pk_) * LETHER_D);
  put (sks_, LETHER_M, lay->sk_col);
#if LETHER_REL_ID == 5
  /* the register witness is (s, e) */
  put (ske_, LETHER_N, lay->sk_col + LETHER_M);
#endif

#if LETHER_REL_ID == 1 || LETHER_REL_ID == 2
  keys = in_range (B_, POLYS (B_) * LETHER_D);
  st.keys = keys;
  st.c = in_range (t_, LETHER_M * LETHER_D);
  put (s_, LETHER_N, 0);
  parts = in_range (ct_, lay->parts * LETHER_D);
#if LETHER_REL_ID == 2
  /* data.h holds each part less t DELTA (c2-rel-data.sage refresh) */
  for (unsigned int i = 0; i < lay->parts * LETHER_D; i++)
    parts[i] = modq (parts[i] + modq ((int64_t)LETHER_T * delta));
#endif
  st.parts = parts;
#endif

#if LETHER_REL_ID != 5
  dec_u = in_range (barC_, LETHER_M * LETHER_D);
  dec_v = malloc (sizeof (int64_t) * LETHER_D);
  for (int k = 0; k < LETHER_D; k++)
    dec_v[k] = modq (-bar_minus_ct_[k]);
#if LETHER_REL_ID == 1
  /* data.h holds the balance after; the API takes the spending */
  for (int i = 0; i < LETHER_M * LETHER_D; i++)
    dec_u[i] = modq (dec_u[i] - st.c[i]);
  for (int k = 0; k < LETHER_D; k++)
    dec_v[k] = modq (dec_v[k] - parts[k]);
  put (mp_, 1, lay->mp_col);
#endif
#if LETHER_REL_ID == 3
  /* data.h holds the spending less the amount; the API takes the spending */
  {
    int same_u = 1;
    for (int i = 0; i < LETHER_M * LETHER_D; i++)
      same_u &= dec_u[i] == modq (spend_u_[i]);
    check (same_u, "ConvertBack u is the spending");
  }
  for (int k = 0; k < LETHER_D; k++)
    dec_v[k] = modq (spend_v_[k]);
  msg = in_range (amount_bits_, LETHER_D);
#endif
#if LETHER_REL_ID == 4
  msg = in_range (msg_, LETHER_D);
#endif
  st.dec_u = dec_u;
  st.dec_v = dec_v;
  st.msg = msg;
  put (bin_h_, lay->length_h, lay->binh_col);
#endif
#if LETHER_REL_ID == 1 || LETHER_REL_ID == 2 || LETHER_REL_ID == 3
  put (bin_m_, lay->length_m, lay->binm_col);
  put (bin_bal_, 1, lay->bal_col);
#endif
}

static int
verify (const uint8_t *p, size_t len)
{
  return FN (verify) (&st, p, len);
}

/* proof 0 against one changed input, then the input restored */
static void
refuse_with (int64_t *cell, int64_t step, const uint8_t *p, size_t len,
             const char *what)
{
  const int64_t old = *cell;
  *cell = modq (old + step);
  check (!verify (p, len), what);
  *cell = old;
}

int
main (int argc, char **argv)
{
  if (argc == 4 && strcmp (argv[1], "gen") == 0)
    {
      uint8_t coins[32];
      uint8_t *proof = malloc (LETHER_MAX_PROOF_BYTES * 2);
      setup ();
      for (int i = 0; i < atoi (argv[3]); i++)
        {
          size_t len = 0;
          char fn[1024];
          coins_of (coins, i);
          if (!FN (prove) (&st, witness, coins, proof, &len))
            return 1;
          snprintf (fn, sizeof fn, "%s/proof-%03d.bin", argv[2], i);
          FILE *f = fopen (fn, "wb");
          if (f == NULL || fwrite (proof, 1, len, f) != len)
            return 1;
          fclose (f);
        }
      return 0;
    }
  if (argc < 3)
    return 2;
  const char *dir = argv[1];
  const int n = atoi (argv[2]);
  uint8_t coins[32];
  uint8_t *proof = malloc (LETHER_MAX_PROOF_BYTES * 2);
  int accepted = 0, same = 0;

  setup ();
  for (int i = 0; i < n; i++)
    {
      size_t len, len2 = 0;
      uint8_t *p = load (dir, i, &len);
      accepted += verify (p, len) == 1;
      coins_of (coins, i);
      FN (prove) (&st, witness, coins, proof, &len2);
      same += len2 == len && memcmp (p, proof, len) == 0;
      free (p);
    }
  printf ("stored proofs accepted %d of %d\n", accepted, n);
  printf ("proofs made again with their coins, same bytes %d of %d\n", same,
          n);
  check (accepted == n, "every stored proof verifies");
  check (same == n, "every proof made again has the same bytes");

  size_t len;
  uint8_t *p = load (dir, 0, &len);
  uint8_t ctx0 = ctx[0];
  ctx[0] ^= 1;
  check (!verify (p, len), "refused: another context hash");
  ctx[0] = ctx0;
  refuse_with ((int64_t *)&st.key[LETHER_N * LETHER_D - 1], 1, p, len,
               "refused: another public key");
#if LETHER_REL_ID != 5
  refuse_with (&dec_u[3], 1, p, len, "refused: another u of the balance");
  refuse_with (&dec_v[0], lether_delta (), p, len,
               "refused: another v of the balance (one step of DELTA)");
#endif
#if LETHER_REL_ID == 3 || LETHER_REL_ID == 4
  refuse_with (&msg[0], 1, p, len, "refused: another message");
#endif
#if LETHER_REL_ID == 1 || LETHER_REL_ID == 2
  refuse_with (&parts[LETHER_D + 5], 1, p, len, "refused: another part");
  refuse_with (&keys[7], 1, p, len, "refused: another key of a part");
  refuse_with ((int64_t *)&st.c[9], 1, p, len, "refused: another c");
#endif
  for (int k = 1; k < 8; k++)
    {
      size_t at = len * k / 8;
      p[at] ^= 0x10;
      char what[64];
      snprintf (what, sizeof what, "refused: flipped byte %zu", at);
      check (!verify (p, len), what);
      p[at] ^= 0x10;
    }
  check (!verify (p, len - 1), "refused: the proof less its last byte");
  p[len] = 0;
  check (!verify (p, len + 1), "refused: the proof and one more byte");
  check (!verify (p, 0), "refused: an empty proof");
  check (!verify (p, LETHER_MAX_PROOF_BYTES + 1),
         "refused: a proof over the largest length");
  memset (proof, 0x00, LETHER_MAX_PROOF_BYTES);
  check (!verify (proof, LETHER_MAX_PROOF_BYTES), "refused: all zero bytes");
  memset (proof, 0xFF, LETHER_MAX_PROOF_BYTES);
  check (!verify (proof, LETHER_MAX_PROOF_BYTES), "refused: all one bytes");
  check (verify (p, len), "proof 0 unchanged is accepted again");
  printf ("%d failures\n", failures);
  return failures == 0 ? 0 : 1;
}
