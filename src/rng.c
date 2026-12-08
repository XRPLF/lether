#include "rng.h"
#include "aes256ctr.h"
#include "lazer.h"
#include "shake128.h"

#include <string.h>

void
rng_init (rng_state_t state, const uint8_t seed[32], uint64_t dom)
{
  _rng_init (state, seed, dom);
}

void
rng_urandom (rng_state_t state, uint8_t *out, size_t outlen)
{
  _rng_urandom (state, out, outlen);
}

void
rng_clear (rng_state_t state)
{
  _rng_clear (state);
}

static void
_rng_init (rng_state_t state, const uint8_t seed[32], uint64_t dom)
{
  dom = htole64 (dom);

#if RNG == RNG_SHAKE128
  _shake128_init (state->state);
  _shake128_absorb (state->state, seed, 32);
  _shake128_absorb (state->state, (uint8_t *)&dom, sizeof (dom));
#elif RNG == RNG_AES256CTR
  {
    /* One key schedule per seed: callers re-key with the same seed for each
       polynomial and change only dom (polymat_urandom), so the schedule of
       the last seed is kept, per thread, and copied when the seed is the
       same. The seed comparison has no early exit. */
    static _Thread_local aes256ctr_state_t keyed;
    static _Thread_local uint8_t keyed_seed[32];
    static _Thread_local int keyed_set = 0;
    uint64_t nonce[2] = { dom, 0 };
    uint8_t diff = 0;
    unsigned int i;

    for (i = 0; i < 32; i++)
      diff |= keyed_seed[i] ^ seed[i];

    if (keyed_set && diff == 0)
      {
        memcpy (state->state, keyed, sizeof (keyed));
        _aes256ctr_setnonce (state->state, (uint8_t *)&nonce);
      }
    else
      {
        _aes256ctr_init (state->state, seed, (uint8_t *)&nonce);
        memcpy (keyed, state->state, sizeof (keyed));
        memcpy (keyed_seed, seed, 32);
        keyed_set = 1;
      }
  }
#endif
}

static void
_rng_urandom (rng_state_t state, uint8_t *out, size_t outlen)
{
  ASSERT_ERR (outlen > 0);

#if RNG == RNG_SHAKE128
  _shake128_squeeze (state->state, out, outlen);
#elif RNG == RNG_AES256CTR
  _aes256ctr_stream (state->state, out, outlen);
#endif
}

static void
_rng_clear (rng_state_t state)
{
#if RNG == RNG_SHAKE128
  _shake128_clear (state->state);
#elif RNG == RNG_AES256CTR
  _aes256ctr_clear (state->state);
#endif
}
