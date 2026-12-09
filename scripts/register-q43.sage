# C2.4 (c2-port): first registration of a key, exact. The owner proves
# that it knows binary s and e with A^T s + e = pk, as exact equations over
# R_q (REL_KEY_EXACT); there is no approximate range proof.
#   witness  w = (s, e); no decryption, no range
# Log q 43, t 23, m 28, n 25 (c2-mmpke-params.sage N 32 43).
# Run from scripts/: sage register-q43.sage > ../demos/register-q43/params.h
rel_name = "register"
has_enc = 0
has_dec = 0
has_binm = 0
has_range = 0
key_exact = 1
eval_t = 23
m_rows = 28
n_cols = 25
q_target_log2 = 43
q_ = 8796093022933
load("c2-rel-codegen.sage")
