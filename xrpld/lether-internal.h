/* lether-internal.h: helpers that lether-rel.c and lether-common.c share. */
#ifndef LETHER_INTERNAL_H
#define LETHER_INTERNAL_H

#include "lether.h"

#include <stdint.h>

/* the public matrix A (lether-pp.c) */
extern const int64_t lether_pp_A[LETHER_M * LETHER_N * LETHER_D];

/* x modulo q, in (-q/2, q/2] */
static inline int64_t
lether_centre (int64_t x)
{
  int64_t r = x % LETHER_Q;
  if (r < 0)
    r += LETHER_Q;
  return r > LETHER_Q / 2 ? r - LETHER_Q : r;
}

/* a b modulo q, in [0, q) */
static inline int64_t
lether_mulmod (int64_t a, int64_t b)
{
  __int128 p = (__int128)a * b % LETHER_Q;
  return (int64_t)(p < 0 ? p + LETHER_Q : p);
}

/* round(q / (4t + 4)) */
int64_t lether_half (void);

/* A^T (LETHER_N x LETHER_M polynomials, row-major) into out */
void lether_transpose_A (int64_t *out);

#endif /* LETHER_INTERNAL_H */
