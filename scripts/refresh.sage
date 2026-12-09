# C2.1c-2 (c2-port): the refresh (MergeInbox with a proof), N = 2 parts
# (holder, issuer; no auditor). The holder decrypts inbox + spending,
# (u', v'), to m', proves sum 2^j (m'_j - t) = sum 2^j bal_j (bal_j binary,
# 32 bits), and encrypts bin_bal + t to holder and issuer with one r:
#   witness  w = (r, sk, bin_h, bin_m, bin_bal)
#   ||(r, c - A r)||_inf <= psi beta0, ||A^T sk - pk||_inf <= psi beta0
#   ||c_i - [q/(2t+2)] t (1 + ... + x^{d-1}) - <b_i, r> - [q/(2t+2)] bin_bal||_inf <= psi beta1
#   decryption of (u', v'), range
# Parameters from c2-mmpke-params.sage 2 32 46: T = 69 (t = 68 is kept, the
# level of every C2 ciphertext), stddev_0 = 6.364, stddev_1 = 4310.463.
# Run from scripts/: sage refresh.sage > ../demos/refresh/params.h
rel_name = "refresh"
has_enc = 1
enc_col = 'bal'
has_dec = 1
has_binm = 1
has_range = 1
num_rec = 2
eval_t = 68
r_stddev = 6.364
y_stddev = 4310.463
load("c2-rel-codegen.sage")
