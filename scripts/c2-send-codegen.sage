# C2 (c2-port): proof parameters for Send without a ring and without a
# linkable tag. Loaded by send-n3.sage and send-n4.sage, which set num_rec
# (N), eval_t (t), y_stddev and r_stddev before loading this file. Writes
# the params.h of the relation to stdout, as zeth-lin-codegen.sage does.
#
# Relation (Lether Transaction, eq. 3.2, with the ring and the tag dropped):
#   witness  w = (r, sk, mp, bin_h, bin_m, bin_bal)
#   ||(r, c - A r)||_inf <= psi beta0, ||A^T sk - pk_s||_inf <= psi beta0
#   ||c_i - <b_i, r> - sigma_i [q/(2t+2)] mp||_inf <= psi beta1, i in [N]
#     sigma = (-1, +1, +1, ...): sender, destination, issuer (, auditor)
#   sk, mp, bin_h, bin_m, bin_bal binary
#   <u', sk> - v' + sum 2^j bin_h_j + [q/(2t+2)] sum 2^j bin_m_j
#                - [q/(4t+4)] = 0                         (decryption)
#   <0^{d-k} || 2^k, m' - t> = <0^{d-k} || 2^k, bin_bal>    (range)
#   with (u', v') = (u_s + c, v_s + c_0), the sender's balance after it.
#
# Witness layout (polynomials):
#   r [0, n) | sk [n, n+m) | mp | bin_h (length2) | bin_m (length) | bin_bal
# Rows of the linear statement:
#   Id (n) | A (m) | A^T (n) | B (N)
# The first n+m+n rows form the first ARP, the last N rows the second ARP.

import sys

d = 64
PSI = 3358

vname = "paramsTP"
name = f"_{vname}"

deg = 64

# module ranks from c2-mmpke-params.sage (the paper's estimator): m = 30
# for the binary key secret, n = 26 for the Gaussian encryption randomness.
# The artifact's Lether demo uses m = 26; C2 keeps the estimator's 30.
if not 'm_rows' in globals():
    m_rows = 30
if not 'n_cols' in globals():
    n_cols = 26

# no linkable tag
n_prime = 0

# C2.1c-2 step 4: a relation script may set q_target_log2 and q_ (the
# prime the tbox codegen picks for it); the default is log2q 46
if not 'q_target_log2' in globals():
    q_target_log2 = 46
if not 'q_' in globals():
    q_ = 70368744177829      # the prime the tbox codegen picks for log2q 46

length2 = ceil(log(round(q_ / (2 * eval_t + 2)), 2))
length = ceil(log(2 * eval_t + 1, 2))
beta_m = (2 * eval_t + 1) - 2 ** (length - 1)

nrows = n_cols + m_rows + n_cols + num_rec
ncols = n_cols + m_rows + 1 + length2 + length + 1

num_norm = 2
add_ARP = 1

# no ring: no indicator vectors, no Hamming weight equations
bit_proof = 0
bit_length = 0
bit_index = 0
mes_index = 0

ring_off = 1
sk_index = n_cols
mp_index = n_cols + m_rows
bin_h_index = mp_index + 1
bin_m_index = bin_h_index + length2
bin_bal_index = bin_m_index + length
balance_range = 32

wdim = ncols
wpart = [list(range(0, n_cols)), list(range(n_cols, wdim))]
wnsub = len(wpart)
wl2 = [0, 0]
wbin = [0, 1]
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
# binary polynomial (sk, mp, bin_h, bin_m, bin_bal).
alpha = ceil(sqrt(n_cols * d * (r_stddev * 1.6) ** 2) + (m_rows + 1 + length + length2 + 1) * d + 2)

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
printc(out)
