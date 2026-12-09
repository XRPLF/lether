# C2.1c-2 (c2-port): proof parameters of the C2 relations without a ring
# and without a linkable tag. Generalises c2-send-codegen.sage; with the
# Send settings (has_enc, has_mp, has_dec, has_binm, has_range all 1) it
# writes the same params.h as c2-send-codegen.sage, byte for byte.
#
# The relation script sets, before it loads this file:
#   rel_name                      name in the comments of params.h
#   has_enc   1: a multi-recipient encryption with one r and N parts
#             (rows Id | A | ... | B, witness starts with r, second ARP)
#   enc_col   'mp': the parts encrypt sigma_i * mp (Send);
#             'bal': the parts encrypt bin_bal + t (the refresh)
#   num_rec   N, the parts (0 without an encryption)
#   has_dec   1: the verifiable decryption equation of (barC, bar_ct)
#   has_binm  1: the decrypted message is secret (bin_m in the witness);
#             0: it is public and folded into sf (Clawback)
#   has_range 1: the balance range equation on bin_m and bin_bal
#   eval_t, r_stddev, y_stddev    from c2-mmpke-params.sage
#   key_exact 1: the register relation of C2.4: witness (s, e), both
#             binary, and the exact equations [A^T | I](s; e) = pk
#             (REL_KEY_EXACT in lin-proofs.c); no approximate range proof
#
# Witness layout (polynomials), each part only when its flag is set:
#   r (n) | sk (m) | e (n, key_exact) | mp | bin_h (length2) | bin_m (length) | bin_bal
# Rows of the linear statement:
#   Id (n) | A (m) | A^T (n) | B (N)      (has_enc)
#   A^T (n)                              (no encryption)
#   none                                 (key_exact: the key rows are exact
#                                         equations, not statement rows)
# The rows before B are the first ARP, the B rows the second ARP.

import sys

d = 64
deg = 64
vname = "paramsTP"
name = f"_{vname}"

if not 'm_rows' in globals():
    m_rows = 30
if not 'n_cols' in globals():
    n_cols = 26
if not 'enc_col' in globals():
    enc_col = 'mp'
if not 'r_stddev' in globals():
    r_stddev = 6.364
if not 'y_stddev' in globals():
    y_stddev = 1
if not 'key_exact' in globals():
    key_exact = 0

n_prime = 0

# log q 46 by default; the log q 43 scripts (C2.1c-2 step 4) set both
if not 'q_target_log2' in globals():
    q_target_log2 = 46
if not 'q_' in globals():
    q_ = 70368744177829      # the mmPKE prime; the tbox codegen picks it for Send
q_fixed = q_

has_mp = 1 if (has_enc and enc_col == 'mp') else 0
if not has_enc:
    num_rec = 0

length2 = ceil(log(round(q_ / (2 * eval_t + 2)), 2)) if has_dec else 0
length = ceil(log(2 * eval_t + 1, 2)) if has_binm else 0
beta_m = ((2 * eval_t + 1) - 2 ** (length - 1)) if has_binm else 0

col = 0
if has_enc:
    col += n_cols
sk_index = col
col += m_rows
key_e_index = 0
if key_exact:
    key_e_index = col
    col += n_cols
mp_index = 0
if has_mp:
    mp_index = col
    col += 1
bin_h_index = 0
if has_dec:
    bin_h_index = col
    col += length2
bin_m_index = 0
if has_binm:
    bin_m_index = col
    col += length
bin_bal_index = 0
if has_range:
    bin_bal_index = col
    col += 1
ncols = col

nfixed = (n_cols + m_rows + n_cols) if has_enc else 0
nrows = nfixed + (num_rec if has_enc else (0 if key_exact else n_cols))

# key_exact has no approximate range proof: one norm proof (binary)
num_norm = 1 if key_exact else 2
approx_proof = 0 if key_exact else 1
add_ARP = 1 if has_enc else 0

REL_NO_DEC = 1
REL_NO_RANGE = 2
REL_KEY_EXACT = 4
rel_flags = (0 if has_dec else REL_NO_DEC) | (0 if has_range else REL_NO_RANGE) \
    | (REL_KEY_EXACT if key_exact else 0)

bit_proof = 0
bit_length = 0
bit_index = 0
mes_index = 0

ring_off = 1
balance_range = 32

wdim = ncols
if has_enc:
    wpart = [list(range(0, n_cols)), list(range(n_cols, wdim))]
    wbin = [0, 1]
else:
    wpart = [list(range(0, wdim))]
    wbin = [1]
wnsub = len(wpart)
wlinf = 20

mod = q_
k = deg / d
P = (mod - 1) / 2
S = wlinf
E = 0

log2q = q_target_log2
lambda2 = ceil(128 / log2q)

nbin_ = 0
for i in range(wnsub):
    if wbin[i] == 1:
        nbin_ += len(wpart[i])
nbin = k * nbin_

n = []
B = []

nprime = k * nrows
Bprime = 15.9 * 5.3

ajtai = [i for i in range(wnsub)]
bdlop = []
m1 = wdim
l = 0

# l2 bound of s1, in the artifact's form: the Gaussian part r plus d per
# binary polynomial
gauss_l2 = sqrt(n_cols * d * (r_stddev * 1.6) ** 2) if has_enc else 0
alpha = ceil(gauss_l2 + (ncols - (n_cols if has_enc else 0)) * d + 2)

# Without an encryption the first ARP proves only ||A^T sk - pk|| <= psi
# alpha4, an approximate bound. alpha4 = sqrt(n d) is the honest ||e|| of a
# registered key: e is binary by the register relation's exact equations
# (key_exact), not by this ARP.
if not has_enc and not key_exact:
    alpha4_override = sqrt(n_cols * d)

verbose = 1
code = 1
loaded = 1
codegen_err = 0
load("c2-lnp-tbox-codegen.sage")

if q != q_:
    print(f"error: the tbox codegen picked q = {q}, the relation assumes {q_}", file=sys.stderr)
    sys.exit(1)
if codegen_err:
    print("error: codegen reported an error", file=sys.stderr)
    sys.exit(1)

s1_indices = []
Ps_indices = []
for i in ajtai:
    if wbin[i] == 1:
        Ps_indices += list(range(len(s1_indices), len(s1_indices) + len(wpart[i])))
    s1_indices += wpart[i]

out = ""
out += f"static const unsigned int {vname}_Ps[{len(Ps_indices)}] = {intlist2intarray(Ps_indices)};\n"
out += f"""
{int_t(f"{vname}_p", q)}
{int_t(f"{vname}_pinv", 1)}
static const unsigned int {vname}_s1_indices[{len(s1_indices)}] = {intlist2intarray(s1_indices)};
static const lin_params_t {vname} = {{
{{ {name}, {deg}, {vname}_p, {vname}_pinv, {k},
{vname}_s1_indices, {len(s1_indices)},
NULL, 0,
{vname}_Ps, {len(Ps_indices)},
NULL, NULL,
NULL, NULL }}
}};
// C2 relation constants for the demo
#define REL_NUM_REC {num_rec}
#define REL_NUM_M {m_rows}
#define REL_NUM_N {n_cols}
#define REL_LENGTH_H {length2}
#define REL_LENGTH_M {length}
#define REL_EVAL_T {eval_t}
#define REL_Q {q}LL
#define REL_NROWS {nrows}
#define REL_NCOLS {ncols}
"""
is_send = has_enc and has_mp and has_dec and has_binm and has_range
if not is_send:
    out += f"""// C2.1c-2 layout of the relation {rel_name}
#define REL_HAS_ENC {int(has_enc)}
#define REL_HAS_MP {int(has_mp)}
#define REL_ENC_BAL {int(has_enc and enc_col == 'bal')}
#define REL_HAS_DEC {int(has_dec)}
#define REL_HAS_BINM {int(has_binm)}
#define REL_HAS_RANGE {int(has_range)}
#define REL_SK_COL {sk_index}
#define REL_MP_COL {mp_index}
#define REL_BINH_COL {bin_h_index}
#define REL_BINM_COL {bin_m_index}
#define REL_BAL_COL {bin_bal_index}
#define REL_NFIXED {nfixed if has_enc else (0 if key_exact else n_cols)}
#define REL_FLAGS {rel_flags}
#define REL_HAS_KEY_EQ {int(key_exact)}
#define REL_KEY_E_COL {key_e_index}
"""
printc(out)
