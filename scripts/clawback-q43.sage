# C2.1c-2 (c2-port): Clawback, a verifiable decryption by the issuer. The
# issuer proves that it knows the key of its pk and that the holder's
# issuer mirror (u, v) decrypts to the public message m' (a polynomial with
# coefficients in [0, 2t+1]; the amount is sum_{j<32} 2^j (m'_j - t)):
#   <u, sk> - v + sum delta_h bin_h + [q/(2t+2)] m' - [q/(4t+4)] = 0
#   witness  w = (sk, bin_h); no range equation
# C2.1c-2 step 4: log q 43, t 23, m 28, n 25 (c2-mmpke-params.sage N 32 43).
# Run from scripts/: sage clawback-q43.sage > ../demos/clawback-q43/params.h
rel_name = "clawback"
has_enc = 0
has_dec = 1
has_binm = 0
has_range = 0
eval_t = 23
m_rows = 28
n_cols = 25
q_target_log2 = 43
q_ = 8796093022933
load("c2-rel-codegen.sage")
