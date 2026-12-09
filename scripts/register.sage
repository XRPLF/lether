# C2.1c-2 (c2-port): first registration, the key proof. The holder proves
# that it knows a binary sk with ||A^T sk - pk||_inf <= psi nu.
#   witness  w = (sk); no decryption, no range
# Run from scripts/: sage register.sage > ../demos/register/params.h
rel_name = "register"
has_enc = 0
has_dec = 0
has_binm = 0
has_range = 0
eval_t = 68
load("c2-rel-codegen.sage")
