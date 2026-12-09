# C2.1c-2 (c2-port): statement and witness of the C2 relations other than
# Send (c2-send-data.sage writes Send, N = 3 and N = 4), and the test data
# of the Convert recompute. Same encryption, keys and encodings as
# c2-send-data.sage. Each relation's equations are checked over R_q before
# data.h is written.
#
# Usage: sage c2-rel-data.sage <relation> <out data.h> <seed> [q m n t]
#   q m n t default to log q 46: 70368744177829 30 26 68
#   relation: convertback | clawback | register | refresh | convert
#
# Encodings (as c2-send-data.sage and the plan's change 2):
#   balance ciphertext (spending, issuer mirror): message bits + t on
#   every coefficient; transfer ciphertext (inbox, a Send part, a Convert
#   part): message bits, no shift. The value of a message m is
#   sum_{j<32} 2^j (m_j - shift).

import sys
import random
from random import gauss

rel = sys.argv[1]
out_path = sys.argv[2]
seed = int(sys.argv[3])
random.seed(seed)
set_random_seed(seed)

q = int(sys.argv[4]) if len(sys.argv) > 4 else 70368744177829
d = 64
m = int(sys.argv[5]) if len(sys.argv) > 5 else 30
n = int(sys.argv[6]) if len(sys.argv) > 6 else 26
k_bits = 32
eval_t = int(sys.argv[7]) if len(sys.argv) > 7 else 68

# c2-mmpke-params.sage at log q 46: the Gaussian parameters of r and y.
# sigma (binary secret, the script's gaussian_parameter_for_binary_secret
# with (d, m, m)), sigma_0 = 2 sqrt(sigma^2 + 1),
# sigma_1 = 2 sqrt(N (n + m) d^2) sqrt(sigma^2 + 1), stddev = sigma / sqrt(2 pi).
SECURITY_LEVEL = 128
REJECTION_TAIL = sqrt(-log(2 ** (-SECURITY_LEVEL)) / pi)
LNP22_SLACK = 189


def gauss_params(N):
    sigma = sqrt(2) * sqrt(log(2 * (d * (m + m)) * (1 + 2 ** (1 + SECURITY_LEVEL))) / pi)
    sigma_0 = 2 * sqrt(sigma ** 2 + 1)
    sigma_1 = 2 * sqrt(N * (n + m) * d ** 2) * sqrt(sigma ** 2 + 1)
    return sigma_0, sigma_1, float(sigma_0 / sqrt(2 * pi)), float(sigma_1 / sqrt(2 * pi))


R.<x> = PolynomialRing(Integers(q))
Rq = R.quotient(x^d + 1, 'xbar')


def centered(c):
    c = int(c) % q
    return c - q if c > q // 2 else c


def cpoly(p):
    return [centered(c) for c in p.lift().list()] + [0] * (d - len(p.lift().list()))


def rnd_div(a, b):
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


DELTA = rnd_div(q, 2 * eval_t + 2)
HALF = rnd_div(q, 4 * eval_t + 4)
ONES = Rq([1] * d)


def value(msg, shift):
    return sum(2 ** j * (msg[j] - shift) for j in range(k_bits))


def rand_bits(nbits):
    return [randint(0, 1) for _ in range(nbits)] + [0] * (d - nbits)


A = [[upoly() for j in range(n)] for i in range(m)]


def keypair():
    sk_s = [bpoly() for _ in range(m)]
    sk_e = [bpoly() for _ in range(n)]
    pk = [sum(A[j][i2] * sk_s[j] for j in range(m)) + sk_e[i2] for i2 in range(n)]
    return sk_s, sk_e, pk


def encrypt(pks, msgs, r_sd, y_sd):
    # one multi-recipient encryption: one r, one c, a part per key
    r = [gpoly(r_sd) for _ in range(n)]
    e_u = [gpoly(r_sd) for _ in range(m)]
    y = [gpoly(y_sd) for _ in pks]
    c = [sum(A[i][j] * r[j] for j in range(n)) + e_u[i] for i in range(m)]
    ct = [sum(pks[i][j] * r[j] for j in range(n)) + y[i] + DELTA * msgs[i] for i in range(len(pks))]
    return r, e_u, y, c, ct


def decrypt_raw(u, v, sk):
    return v - sum(u[j] * sk[j] for j in range(m))


def decrypt(u, v, sk):
    # the message in [0, 2t+2): a message near t+1 is near q/2
    return [rnd_div(centered(cf), DELTA) % (2 * eval_t + 2) for cf in cpoly(decrypt_raw(u, v, sk))]


def dec_witness(u1, v1, sk, msg_public=None):
    # m' and the noise decomposition of (u1, v1) under sk
    mn_c = cpoly(decrypt_raw(u1, v1, sk))
    dec_m, cval = [], []
    for i in range(d):
        xi = rnd_div(mn_c[i], DELTA) % (2 * eval_t + 2)
        de = centered(mn_c[i] - xi * DELTA)
        assert abs(de) < HALF, "decryption noise too large"
        dec_m.append(xi)
        cval.append(de + HALF)
    _, beta2, length2 = decompose(cval[0], DELTA)
    bin_h = [[0] * d for _ in range(length2)]
    for i in range(d):
        bits, _, _ = decompose(cval[i], DELTA)
        for j in range(length2):
            bin_h[j][i] = bits[j]
    delta_h = [[0] * d for _ in range(length2)]
    for j in range(length2):
        delta_h[j][0] = 2 ** j if j < length2 - 1 else beta2
    return dec_m, bin_h, delta_h, length2


def binm_witness(dec_m):
    _, beta, length = decompose(dec_m[0], 2 * eval_t + 1)
    bin_m = [[0] * d for _ in range(length)]
    for i in range(d):
        bits, _, _ = decompose(dec_m[i], 2 * eval_t + 1)
        for j in range(length):
            bin_m[j][i] = bits[j]
    delta_m = [[0] * d for _ in range(length)]
    for j in range(length):
        delta_m[j][0] = centered((2 ** j if j < length - 1 else beta) * DELTA)
    return bin_m, delta_m, beta, length


def check_range(bin_m, beta, length, bal_bits):
    w = [2 ** l2 if l2 < length - 1 else beta for l2 in range(length)]
    acc = 0
    for j in range(k_bits):
        acc += 2 ** j * sum(w[l2] * bin_m[l2][j] for l2 in range(length))
        acc -= 2 ** j * bal_bits[j]
    acc -= eval_t * (2 ** k_bits - 1)
    assert acc == 0, "range equation does not hold"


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


arrays = []
notes = []
sk_s, sk_e, pk_s = keypair()
arrays += [("A_", flat([A[i][j] for i in range(m) for j in range(n)])),
           ("AT_", flat([A[j][i] for i in range(n) for j in range(m)])),
           ("pk_", flat(pk_s)), ("sks_", flat(sk_s)), ("ske_", flat(sk_e))]
_, _, r_sd2, y_sd2 = gauss_params(2)


def write_dec(u1, v1, sk, sf_poly, bin_m=None, delta_m=None):
    # <u1, sk> - v1 + sum delta_h bin_h + sum delta_m bin_m + sf = 0
    global arrays
    arrays += [("barC_", flat(u1)), ("bar_minus_ct_", cpoly(-v1)), ("sf_", cpoly(sf_poly))]


if rel == "register":
    notes.append("register: pk = A^T sk + e, sk and e binary")

elif rel == "convertback":
    # spending: a balance ciphertext of mo; ConvertBack of the public amount a
    while True:
        mo_bits = rand_bits(30)
        a_bits = rand_bits(30)
        if value(mo_bits, 0) >= value(a_bits, 0):
            break
    _, _, _, u_s, ct = encrypt([pk_s], [Rq([b + eval_t for b in mo_bits])], r_sd2, y_sd2)
    v_s = ct[0]
    u1 = u_s
    v1 = v_s - DELTA * Rq(a_bits)
    dec_m, bin_h, delta_h, length2 = dec_witness(u1, v1, sk_s)
    bal = value(dec_m, eval_t)
    assert bal == value(mo_bits, 0) - value(a_bits, 0) and bal >= 0
    bal_bits = [(bal >> j) & 1 for j in range(d)]
    bin_m, delta_m, beta, length = binm_witness(dec_m)
    check_range(bin_m, beta, length, bal_bits)
    sf = Rq([-HALF] * d)
    lhs = sum(u1[j] * sk_s[j] for j in range(m)) - v1 + sum(Rq(delta_h[j]) * Rq(bin_h[j]) for j in range(length2)) \
        + sum(Rq(delta_m[j]) * Rq(bin_m[j]) for j in range(length)) + sf
    assert lhs == 0, "decryption equation does not hold"
    write_dec(u1, v1, sk_s, sf)
    arrays += [("delta_h_", sum(delta_h, [])), ("delta_factor_m_", sum(delta_m, [])),
               ("bin_h_", sum(bin_h, [])), ("bin_m_", sum(bin_m, [])), ("bin_bal_", bal_bits),
               ("spend_u_", flat(u_s)), ("spend_v_", cpoly(v_s)), ("amount_bits_", a_bits)]
    notes.append(f"convertback: spending {value(mo_bits, 0)}, amount {value(a_bits, 0)}, balance after {bal}")

elif rel == "clawback":
    # the issuer's mirror of the holder: a balance ciphertext of mo plus a
    # transfer ciphertext of mp, both under the issuer's key
    skI_s, skI_e, pkI = keypair()
    arrays = [a for a in arrays if a[0] not in ("pk_", "sks_")]
    arrays += [("pk_", flat(pkI)), ("sks_", flat(skI_s))]
    mo_bits = rand_bits(30)
    mp_bits = rand_bits(30)
    _, _, _, u_a, ct_a = encrypt([pkI], [Rq([b + eval_t for b in mo_bits])], r_sd2, y_sd2)
    _, _, _, u_b, ct_b = encrypt([pkI], [Rq(mp_bits)], r_sd2, y_sd2)
    u1 = [u_a[i] + u_b[i] for i in range(m)]
    v1 = ct_a[0] + ct_b[0]
    dec_m, bin_h, delta_h, length2 = dec_witness(u1, v1, skI_s)
    assert dec_m == [mo_bits[i] + mp_bits[i] + eval_t for i in range(d)]
    amount = value(dec_m, eval_t)
    assert amount == value(mo_bits, 0) + value(mp_bits, 0)
    sf = DELTA * Rq(dec_m) - Rq([HALF] * d)
    lhs = sum(u1[j] * skI_s[j] for j in range(m)) - v1 + sum(Rq(delta_h[j]) * Rq(bin_h[j]) for j in range(length2)) + sf
    assert lhs == 0, "decryption equation does not hold"
    write_dec(u1, v1, skI_s, sf)
    arrays += [("delta_h_", sum(delta_h, [])), ("bin_h_", sum(bin_h, [])), ("msg_", dec_m)]
    notes.append(f"clawback: mirror decrypts to a message of value {amount}")

elif rel == "refresh":
    # inbox: two Send parts (transfer ciphertexts) to the holder; spending:
    # a balance ciphertext. The holder decrypts inbox + spending and
    # re-encrypts the balance to holder and issuer: parts of bin_bal + t.
    skI_s, skI_e, pkI = keypair()
    mo_bits, p1_bits, p2_bits = rand_bits(29), rand_bits(29), rand_bits(29)
    _, _, _, u_s, ct_s = encrypt([pk_s], [Rq([b + eval_t for b in mo_bits])], r_sd2, y_sd2)
    _, _, _, u_1, ct_1 = encrypt([pk_s], [Rq(p1_bits)], r_sd2, y_sd2)
    _, _, _, u_2, ct_2 = encrypt([pk_s], [Rq(p2_bits)], r_sd2, y_sd2)
    u1 = [u_s[i] + u_1[i] + u_2[i] for i in range(m)]
    v1 = ct_s[0] + ct_1[0] + ct_2[0]
    dec_m, bin_h, delta_h, length2 = dec_witness(u1, v1, sk_s)
    bal = value(dec_m, eval_t)
    assert bal == value(mo_bits, 0) + value(p1_bits, 0) + value(p2_bits, 0) and 0 <= bal < 2 ** k_bits
    bal_bits = [(bal >> j) & 1 for j in range(d)]
    bin_m, delta_m, beta, length = binm_witness(dec_m)
    check_range(bin_m, beta, length, bal_bits)
    sf = Rq([-HALF] * d)
    lhs = sum(u1[j] * sk_s[j] for j in range(m)) - v1 + sum(Rq(delta_h[j]) * Rq(bin_h[j]) for j in range(length2)) \
        + sum(Rq(delta_m[j]) * Rq(bin_m[j]) for j in range(length)) + sf
    assert lhs == 0, "decryption equation does not hold"
    write_dec(u1, v1, sk_s, sf)
    pks = [pk_s, pkI]
    new_msg = Rq([b + eval_t for b in bal_bits])
    r, e_u, y, c, ct = encrypt(pks, [new_msg, new_msg], r_sd2, y_sd2)
    for i, sk in enumerate([sk_s, skI_s]):
        assert decrypt(c, ct[i], sk) == [b + eval_t for b in bal_bits], f"part {i} does not decrypt"
    # B rows: pk_i at r, [q/(2t+2)] at bin_bal; target ct_i - [q/(2t+2)] t (1 + ... + x^{d-1})
    ctt = [ct[i] - DELTA * eval_t * ONES for i in range(2)]
    for i in range(2):
        assert ctt[i] - sum(pks[i][j] * r[j] for j in range(n)) - DELTA * Rq(bal_bits) == y[i]
    encdelta = []
    for i in range(2):
        p = [0] * d
        p[0] = centered(DELTA)
        encdelta += p
    arrays += [("delta_h_", sum(delta_h, [])), ("delta_factor_m_", sum(delta_m, [])),
               ("bin_h_", sum(bin_h, [])), ("bin_m_", sum(bin_m, [])), ("bin_bal_", bal_bits),
               ("s_", flat(r)), ("t_", flat(c)), ("B_", flat([pks[i][j] for i in range(2) for j in range(n)])),
               ("encdelta_", encdelta), ("ct_", flat(ctt))]
    notes.append(f"refresh: spending {value(mo_bits, 0)} + inbox {value(p1_bits, 0)} + {value(p2_bits, 0)} = {bal}")

elif rel == "convert":
    # Convert of the public amount a to holder (inbox) and issuer, with the
    # randomness revealed. beta0 = psi sqrt((m+n) d) tau sigma_0 and
    # beta1 = psi sqrt(N d) tau sigma_1 (lether-full.txt near line 248),
    # psi = LNP22_SLACK, tau = REJECTION_TAIL (c2-mmpke-params.sage).
    N = 2
    sigma_0, sigma_1, r_sd, y_sd = gauss_params(N)
    beta0 = floor(LNP22_SLACK * sqrt((m + n) * d) * REJECTION_TAIL * sigma_0)
    beta1 = floor(LNP22_SLACK * sqrt(N * d) * REJECTION_TAIL * sigma_1)
    skI_s, skI_e, pkI = keypair()
    a_bits = rand_bits(32)
    pks = [pk_s, pkI]
    r, e_u, y, c, ct = encrypt(pks, [Rq(a_bits)] * N, r_sd, y_sd)
    for i, sk in enumerate([sk_s, skI_s]):
        assert decrypt(c, ct[i], sk) == a_bits
    arrays += [("B_", flat([pks[i][j] for i in range(N) for j in range(n)])),
               ("r_", flat(r)), ("eu_", flat(e_u)), ("y_", flat(y)), ("c_", flat(c)), ("ct_", flat(ct)),
               ("amount_bits_", a_bits)]
    notes.append(f"convert: amount {value(a_bits, 0)}, beta0 {beta0}, beta1 {beta1}, "
                 f"sigma_0 {float(sigma_0):.3f}, sigma_1 {float(sigma_1):.3f}, stddev_0 {r_sd:.3f}, stddev_1 {y_sd:.3f}")
    notes.append(f"convert: largest |coefficient| of (r, e_u) {max(abs(v) for v in flat(r) + flat(e_u))}, of y {max(abs(v) for v in flat(y))}")
    extra = (f"#define CONV_N {N}\n#define CONV_BETA0 {beta0}LL\n#define CONV_BETA1 {beta1}LL\n#define CONV_DELTA {DELTA}LL\n"
             f"#define CONV_Q {q}LL\n#define CONV_M {m}\n#define CONV_NR {n}\n")
else:
    print(f"unknown relation {rel}", file=sys.stderr)
    sys.exit(2)

# lin-proofs.c reads barC_ (its ring path); a relation without a
# decryption writes zeros, which the ring_off path does not use
if rel != "convert" and "barC_" not in [nm for nm, _ in arrays]:
    arrays += [("barC_", [0] * (m * d)), ("bar_minus_ct_", [0] * d), ("sf_", [0] * d)]

with open(out_path, "w") as f:
    f.write("#include <stdint.h>\n\n")
    f.write(f"// generated by c2-rel-data.sage {rel} seed={seed}\n")
    for nl in notes:
        f.write(f"// {nl}\n")
    f.write("\n")
    if rel == "convert":
        f.write(extra + "\n")
    for nm, data in arrays:
        f.write(c_array(nm, data))

print(f"wrote {out_path}")
for nl in notes:
    print(nl)
_, _, r3, y3 = gauss_params(3)
print(f"check: stddev_0 {r3:.3f} and stddev_1 at N = 3 {y3:.3f} (at m {m}, n {n})")
