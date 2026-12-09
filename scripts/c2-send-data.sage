# C2 (c2-port): statement and witness of the Send relation without a ring
# (see c2-send-codegen.sage), for the demo. Rewritten from
# demos/Lether/generate-demo-data.sage with the ring and the tag removed.
#
# Usage: sage c2-send-data.sage <N> <t> <r_stddev> <y_stddev> <out data.h> <seed> [m] [n] [q]
#   recipient 0 = sender (sigma -1), 1 = destination, 2 = issuer,
#   3 = auditor (sigma +1).
# Every recipient has a real key pair. The script checks that each part
# decrypts to its message and that every equation of the relation holds
# over Z_q before it writes data.h.

import sys
import random
from random import gauss

N = int(sys.argv[1])
eval_t = int(sys.argv[2])
r_stddev = float(sys.argv[3])
y_stddev = float(sys.argv[4])
out_path = sys.argv[5]
seed = int(sys.argv[6])

random.seed(seed)
set_random_seed(seed)

q = int(sys.argv[9]) if len(sys.argv) > 9 else 70368744177829
d = 64
m = int(sys.argv[7]) if len(sys.argv) > 7 else 30
n = int(sys.argv[8]) if len(sys.argv) > 8 else 26
k_bits = 32

R.<x> = PolynomialRing(Integers(q))
Rq = R.quotient(x^d + 1, 'xbar')


def centered(c):
    c = int(c) % q
    return c - q if c > q // 2 else c


def cpoly(p):
    return [centered(c) for c in p.lift().list()] + [0] * (d - len(p.lift().list()))


def rnd_div(a, b):
    # round(a / b) for integers, b > 0, half away from zero
    if a >= 0:
        return (2 * a + b) // (2 * b)
    return -((-2 * a + b) // (2 * b))


def gpoly(sigma):
    return Rq([int(round(gauss(0, sigma))) for _ in range(d)])


def upoly():
    return Rq([randint(-(q // 2), q // 2) for _ in range(d)])


def bpoly():
    return Rq([randint(0, 1) for _ in range(d)])


def decompose(elem, bound):
    # elem = sum_{j < length-1} 2^j b_j + beta * b_last, 0 <= elem < bound
    length = ceil(log(bound, 2))
    beta = bound - 2 ** (length - 1)
    assert 0 <= elem < bound
    if elem >= beta:
        tmp = elem - beta
        flag = 1
    else:
        tmp = elem
        flag = 0
    assert tmp < 2 ** (length - 1)
    bits = [(tmp >> j) & 1 for j in range(length - 1)] + [flag]
    return bits, beta, length


DELTA = rnd_div(q, 2 * eval_t + 2)       # [q/(2t+2)]
HALF = rnd_div(q, 4 * eval_t + 4)        # [q/(4t+4)]
sigma_vec = [-1] + [1] * (N - 1)

# public matrix A (m x n) and key pairs pk = A^T s + e, (s, e) binary
A = [[upoly() for j in range(n)] for i in range(m)]
keys = []
for i in range(N):
    sk_s = [bpoly() for _ in range(m)]
    sk_e = [bpoly() for _ in range(n)]
    pk = [sum(A[j][i2] * sk_s[j] for j in range(m)) + sk_e[i2] for i2 in range(n)]
    keys.append((sk_s, sk_e, pk))
sk_s, sk_e, pk_s = keys[0]

# sender's balance before the transfer: a fresh balance ciphertext of mo
# (k_bits random bits), with Lether's balance shift t on every coefficient
while True:
    mo_bits = [randint(0, 1) for _ in range(30)] + [0] * (d - 30)
    mp_bits = [randint(0, 1) for _ in range(30)] + [0] * (d - 30)
    vo = sum(2 ** j * mo_bits[j] for j in range(k_bits))
    va = sum(2 ** j * mp_bits[j] for j in range(k_bits))
    if vo >= va:
        break
mo = Rq([b + eval_t for b in mo_bits])
mp = Rq(mp_bits)

r2 = [gpoly(r_stddev) for _ in range(n)]
e2 = [gpoly(r_stddev) for _ in range(m)]
u_s = [sum(A[i][j] * r2[j] for j in range(n)) + e2[i] for i in range(m)]
v_s = sum(pk_s[j] * r2[j] for j in range(n)) + gpoly(y_stddev) + DELTA * mo

# the multi-recipient encryption of the Send: one r, one c, N parts
r = [gpoly(r_stddev) for _ in range(n)]
e_u = [gpoly(r_stddev) for _ in range(m)]
y = [gpoly(y_stddev) for _ in range(N)]
c = [sum(A[i][j] * r[j] for j in range(n)) + e_u[i] for i in range(m)]
ct = [sum(keys[i][2][j] * r[j] for j in range(n)) + y[i] + DELTA * sigma_vec[i] * mp for i in range(N)]


def decrypt(u, v, sk):
    mn = v - sum(u[j] * sk[j] for j in range(m))
    return [rnd_div(centered(cf), DELTA) for cf in cpoly(mn)], mn


# each recipient decrypts its part to sigma_i * mp
for i in range(N):
    msg, _ = decrypt(c, ct[i], keys[i][0])
    assert msg == [sigma_vec[i] * b for b in mp_bits], f"part {i} does not decrypt"

# sender's balance after the transfer
u1 = [u_s[i] + c[i] for i in range(m)]
v1 = v_s + ct[0]
mn = v1 - sum(u1[j] * sk_s[j] for j in range(m))
mn_c = cpoly(mn)
dec_m = []
cval = []
for i in range(d):
    xi = rnd_div(mn_c[i], DELTA) % (2 * eval_t + 2)
    de = centered(mn_c[i] - xi * DELTA)
    assert abs(de) < HALF, "decryption noise too large"
    dec_m.append(xi)
    cval.append(de + HALF)
expect = [mo_bits[i] + eval_t - mp_bits[i] for i in range(d)]
assert dec_m == expect, "sender's new balance does not decrypt"
bal = sum(2 ** j * (dec_m[j] - eval_t) for j in range(k_bits))
assert bal == vo - va and bal >= 0
bal_bits = [(bal >> j) & 1 for j in range(d)]

# bit decompositions
_, beta, length = decompose(dec_m[0], 2 * eval_t + 1)
bin_m = [[0] * d for _ in range(length)]
for i in range(d):
    bits, _, _ = decompose(dec_m[i], 2 * eval_t + 1)
    for j in range(length):
        bin_m[j][i] = bits[j]
_, beta2, length2 = decompose(cval[0], DELTA)
bin_h = [[0] * d for _ in range(length2)]
for i in range(d):
    bits, _, _ = decompose(cval[i], DELTA)
    for j in range(length2):
        bin_h[j][i] = bits[j]

delta_h = [[0] * d for _ in range(length2)]
for j in range(length2):
    delta_h[j][0] = 2 ** j if j < length2 - 1 else beta2
delta_m = [[0] * d for _ in range(length)]
for j in range(length):
    delta_m[j][0] = centered((2 ** j if j < length - 1 else beta) * DELTA)
sf = [centered(-HALF)] * d

# check the decryption equation over R_q:
# <u1, sk> - v1 + sum delta_h_j bin_h_j + sum delta_m_j bin_m_j + sf = 0
lhs = sum(u1[j] * sk_s[j] for j in range(m)) - v1
lhs += sum(Rq(delta_h[j]) * Rq(bin_h[j]) for j in range(length2))
lhs += sum(Rq(delta_m[j]) * Rq(bin_m[j]) for j in range(length))
lhs += Rq(sf)
assert lhs == 0, "decryption equation does not hold"

# check the range equation over Z_q:
# sum_{j<k} 2^j (sum_l w_l bin_m_l[j]) - t (2^k - 1) - sum_{j<k} 2^j bal_j = 0
w = [2 ** l2 if l2 < length - 1 else beta for l2 in range(length)]
acc = 0
for j in range(k_bits):
    acc += 2 ** j * sum(w[l2] * bin_m[l2][j] for l2 in range(length))
    acc -= 2 ** j * bal_bits[j]
acc -= eval_t * (2 ** k_bits - 1)
assert acc == 0, "range equation does not hold"
assert q >= 2 ** k_bits * (2 * eval_t + 1), "inner product condition q >= 2^k (2t+1)"


def flat(polys):
    outl = []
    for p in polys:
        outl += cpoly(p)
    return outl


def c_array(name, data):
    lines = [f"static int64_t {name}[] = {{"]
    for i in range(0, len(data), 8):
        line = "  " + ", ".join(str(v) for v in data[i:i + 8])
        if i + 8 < len(data):
            line += ","
        lines.append(line)
    lines.append("};\n")
    return "\n".join(lines)


A_list = flat([A[i][j] for i in range(m) for j in range(n)])
AT_list = flat([A[j][i] for i in range(n) for j in range(m)])
B_list = flat([keys[i][2][j] for i in range(N) for j in range(n)])
sigdelta = []
for i in range(N):
    p = [0] * d
    p[0] = centered(sigma_vec[i] * DELTA)
    sigdelta += p

with open(out_path, "w") as f:
    f.write("#include <stdint.h>\n\n")
    f.write(f"// generated by c2-send-data.sage N={N} t={eval_t} seed={seed}\n")
    f.write(f"// mo = {vo}, amount = {va}, balance after = {bal}\n\n")
    f.write(c_array("A_", A_list))
    f.write(c_array("AT_", AT_list))
    f.write(c_array("s_", flat(r)))
    f.write(c_array("t_", flat(c)))
    f.write(c_array("pk_", flat(pk_s)))
    f.write(c_array("B_", B_list))
    f.write(c_array("sigdelta_", sigdelta))
    f.write(c_array("ct_", flat(ct)))
    f.write(c_array("sks_", flat(sk_s)))
    f.write(c_array("mp_", cpoly(mp)))
    f.write(c_array("barC_", flat(u1)))
    f.write(c_array("bar_minus_ct_", cpoly(-v1)))
    f.write(c_array("sf_", sf))
    f.write(c_array("delta_h_", sum(delta_h, [])))
    f.write(c_array("delta_factor_m_", sum(delta_m, [])))
    f.write(c_array("bin_h_", sum(bin_h, [])))
    f.write(c_array("bin_m_", sum(bin_m, [])))
    f.write(c_array("bin_bal_", bal_bits))

print(f"wrote {out_path}: N={N} t={eval_t} length={length} beta_m={beta} length2={length2} beta2={beta2}")
print(f"mo={vo} amount={va} balance_after={bal}")
