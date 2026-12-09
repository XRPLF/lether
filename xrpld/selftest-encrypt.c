/* selftest-encrypt.c: lether_encrypt against the Convert test data of
 * c2-rel-data.sage (demos/convert-q43/data.h on the include path). The
 * ciphertext it gives from the revealed randomness must be the data's. */
#include "data.h"
#include "lether.h"

#include <stdio.h>

static int64_t
modq (int64_t x)
{
  int64_t r = x % LETHER_Q;
  return r < 0 ? r + LETHER_Q : r;
}

int
main (void)
{
  static int64_t c[LETHER_M * LETHER_D], v[CONV_N * LETHER_D];
  int failures = 0;

  if (lether_delta () != CONV_DELTA)
    {
      printf ("FAIL: DELTA %lld, the data's %lld\n", (long long)lether_delta (),
              (long long)CONV_DELTA);
      failures++;
    }
  lether_encrypt (B_, CONV_N, r_, eu_, y_, amount_bits_, c, v);
  for (int i = 0; i < LETHER_M * LETHER_D; i++)
    failures += c[i] != modq (c_[i]);
  for (int i = 0; i < CONV_N * LETHER_D; i++)
    failures += v[i] != modq (ct_[i]);
  printf ("%s: lether_encrypt gives the Convert data's ciphertext\n",
          failures == 0 ? "pass" : "FAIL");
  return failures == 0 ? 0 : 1;
}
