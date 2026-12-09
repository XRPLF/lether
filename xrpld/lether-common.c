/* lether-common.c: the parts of the lether.h API that do not depend on a
   relation. */
#include "lether-internal.h"
#include "lether.h"

#include <string.h>

/* round(a / b) for a >= 0, b > 0, half away from zero (c2-rel-data.sage) */
static int64_t
round_div (int64_t a, int64_t b)
{
  return (2 * a + b) / (2 * b);
}

LETHER_API int64_t
lether_delta (void)
{
  return round_div (LETHER_Q, 2 * LETHER_T + 2);
}

int64_t
lether_half (void)
{
  return round_div (LETHER_Q, 4 * LETHER_T + 4);
}

void
lether_transpose_A (int64_t *out)
{
  for (unsigned int i = 0; i < LETHER_N; i++)
    for (unsigned int j = 0; j < LETHER_M; j++)
      memcpy (&out[(i * LETHER_M + j) * LETHER_D],
              &lether_pp_A[(j * LETHER_N + i) * LETHER_D],
              sizeof (int64_t) * LETHER_D);
}

/* acc += a b in Z[x]/(x^64 + 1). With a reduced modulo q (below 2^43) and
   any int64 b, one product is below 2^106 and a sum of 64 LETHER_N of
   them below 2^117, so acc does not overflow. */
static void
mul_acc (__int128 acc[LETHER_D], const int64_t *a, const int64_t *b)
{
  for (unsigned int i = 0; i < LETHER_D; i++)
    {
      if (a[i] == 0)
        continue;
      for (unsigned int j = 0; j < LETHER_D; j++)
        {
          const __int128 p = (__int128)a[i] * b[j];
          if (i + j < LETHER_D)
            acc[i + j] += p;
          else
            acc[i + j - LETHER_D] -= p;
        }
    }
}

static int64_t
modq (__int128 v)
{
  int64_t r = (int64_t)(v % LETHER_Q);
  return r < 0 ? r + LETHER_Q : r;
}

LETHER_API void
lether_encrypt (const int64_t *keys, unsigned int nparts, const int64_t *r,
                const int64_t *eu, const int64_t *y, const int64_t *msg,
                int64_t *c, int64_t *v)
{
  const int64_t delta = lether_delta ();
  int64_t key[LETHER_D];
  __int128 acc[LETHER_D];

  for (unsigned int i = 0; i < LETHER_M; i++)
    {
      for (unsigned int k = 0; k < LETHER_D; k++)
        acc[k] = eu[i * LETHER_D + k];
      for (unsigned int j = 0; j < LETHER_N; j++)
        mul_acc (acc, &lether_pp_A[(i * LETHER_N + j) * LETHER_D],
                 &r[j * LETHER_D]);
      for (unsigned int k = 0; k < LETHER_D; k++)
        c[i * LETHER_D + k] = modq (acc[k]);
    }
  for (unsigned int i = 0; i < nparts; i++)
    {
      for (unsigned int k = 0; k < LETHER_D; k++)
        acc[k] = (__int128)y[i * LETHER_D + k]
                 + (__int128)delta * lether_centre (msg[k]);
      for (unsigned int j = 0; j < LETHER_N; j++)
        {
          for (unsigned int k = 0; k < LETHER_D; k++)
            key[k] = lether_centre (keys[(i * LETHER_N + j) * LETHER_D + k]);
          mul_acc (acc, key, &r[j * LETHER_D]);
        }
      for (unsigned int k = 0; k < LETHER_D; k++)
        v[i * LETHER_D + k] = modq (acc[k]);
    }
}

LETHER_API void
lether_public_key (const int64_t *s, const int64_t *e, int64_t *pk)
{
  __int128 acc[LETHER_D];

  for (unsigned int i = 0; i < LETHER_N; i++)
    {
      for (unsigned int k = 0; k < LETHER_D; k++)
        acc[k] = e[i * LETHER_D + k];
      for (unsigned int j = 0; j < LETHER_M; j++)
        mul_acc (acc, &lether_pp_A[(j * LETHER_N + i) * LETHER_D],
                 &s[j * LETHER_D]);
      for (unsigned int k = 0; k < LETHER_D; k++)
        pk[i * LETHER_D + k] = modq (acc[k]);
    }
}
