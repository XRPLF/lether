# C2.1c-2 (c2-port): ConvertBack. The holder proves that it knows the key
# of pk and that its spending balance less the public amount a,
#   (u', v') = (u_s, v_s - [q/(2t+2)] a_bits),
# decrypts to a message m' with sum 2^j (m'_j - t) = sum 2^j bal_j,
# bal_j binary (32 bits): the balance after ConvertBack is not negative.
#   witness  w = (sk, bin_h, bin_m, bin_bal)
#   ||A^T sk - pk||_inf <= psi nu, decryption, range
# Run from scripts/: sage convertback.sage > ../demos/convertback/params.h
rel_name = "convertback"
has_enc = 0
has_dec = 1
has_binm = 1
has_range = 1
eval_t = 68
load("c2-rel-codegen.sage")
