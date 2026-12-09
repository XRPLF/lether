# C2.1c-2 (c2-port): first registration, the key proof. The holder proves
# that it knows a binary sk with ||A^T sk - pk||_inf <= psi nu.
#   witness  w = (sk); no decryption, no range
# C2.1c-2 step 4: log q 43, t 23, m 28, n 25 (c2-mmpke-params.sage N 32 43).
# Run from scripts/: sage register-q43.sage > ../demos/register-q43/params.h
rel_name = "register"
has_enc = 0
has_dec = 0
has_binm = 0
has_range = 0
eval_t = 23
m_rows = 28
n_cols = 25
q_target_log2 = 43
q_ = 8796093022933
load("c2-rel-codegen.sage")
