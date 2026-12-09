# C2.1c-2 (c2-port): the refresh (MergeInbox with a proof), N = 2 parts
# (holder, issuer; no auditor). The holder decrypts inbox + spending,
# (u', v'), to m', proves sum 2^j (m'_j - t) = sum 2^j bal_j (bal_j binary,
# 32 bits), and encrypts bin_bal + t to holder and issuer with one r:
#   witness  w = (r, sk, bin_h, bin_m, bin_bal)
#   ||(r, c - A r)||_inf <= psi beta0, ||A^T sk - pk||_inf <= psi beta0
#   ||c_i - [q/(2t+2)] t (1 + ... + x^{d-1}) - <b_i, r> - [q/(2t+2)] bin_bal||_inf <= psi beta1
#   decryption of (u', v'), range
# Parameters from c2-mmpke-params.sage 2 32 43: T = 24 (t = 23 by the plan's
# rule, the level of every C2 ciphertext), stddev_0 = 6.362, stddev_1 = 4191.967.
# C2.1c-2 step 4: log q 43, t 23, m 28, n 25 (c2-mmpke-params.sage N 32 43).
# Run from scripts/: sage refresh-q43.sage > ../demos/refresh-q43/params.h
rel_name = "refresh"
has_enc = 1
enc_col = 'bal'
has_dec = 1
has_binm = 1
has_range = 1
num_rec = 2
eval_t = 23
r_stddev = 6.362
y_stddev = 4191.967
m_rows = 28
n_cols = 25
q_target_log2 = 43
q_ = 8796093022933
load("c2-rel-codegen.sage")
