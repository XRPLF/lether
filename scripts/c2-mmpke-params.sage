# C2 (c2-port): parametrised copy of ref-ah-mmpke-params.sage.
# Usage: sage c2-mmpke-params.sage <N> <k> [logq]
#   N    = recipients of one multi-recipient encryption
#   k    = bits of the amount (inner product condition q >= 2^k (2t+1))
#   logq = fix log2(q); without it the script starts at INITIAL_LOG_Q and
#          grows logq until T >= 1 and the inner product condition hold.
# For the given logq it prints the largest evaluation level T with
#   dec_error * (T + 1) < 2^logq / (4T + 4)      (the script's own check)
#   2^logq >= 2^k * (2T + 1)                     (paper section 3.1)
#
# Parameter selection for Lether Ref-AH mmPKE.
#
# This optional SageMath script reproduces the concrete Ref-AH mmPKE
# parameters and size estimates used for the standard Lether setting in
# the CCS 2026 artifact. It is not used by the quick-check path.
#
# Run from the artifact root with:
#   sage scripts/ref-ah-mmpke-params.sage
# or from scripts/ with:
#   sage ref-ah-mmpke-params.sage

import logging
import sys

try:
    load("../third_party/estimator.py")
except OSError:
    load("third_party/estimator.py")


SECURITY_LEVEL = 128
DEGREE = 64
NU = 1
BAR_NU = 2
NUM_RECIPIENTS = int(sys.argv[1])
AMOUNT_BITS = int(sys.argv[2])
FIXED_LOG_Q = int(sys.argv[3]) if len(sys.argv) > 3 else None
EVALUATION_LEVEL = 60
INITIAL_LOG_Q = 46
INITIAL_MLWE_RANK = 20
REJECTION_TAIL = sqrt(-log(2**(-SECURITY_LEVEL)) / pi)
LNP22_SLACK = 189

# Set this to True if one wants the underlying LWE estimator to print all
# attack estimates during the search.
VERBOSE_ESTIMATOR = False


def configure_estimator_logging(verbose):
    level = logging.INFO if verbose else logging.WARNING
    logging.getLogger("estimator").setLevel(level)
    for name in ("binsearch", "repeat", "guess"):
        logging.getLogger(name).setLevel(level)


def mlwe_delta_for_uniform_secret(bar_nu, module_rank, degree, logq):
    lwe_dimension = module_rank * degree
    q = 2**logq
    stddev = float(sqrt((bar_nu**2 - 1) / 12))
    alpha = alphaf(sigmaf(stddev), q)

    enum_est = estimate_lwe(lwe_dimension, alpha, q, reduction_cost_model=BKZ.enum)
    sieve_est = estimate_lwe(lwe_dimension, alpha, q, reduction_cost_model=BKZ.sieve)
    return max(
        enum_est["usvp"]["delta_0"], enum_est["dec"]["delta_0"], enum_est["dual"]["delta_0"],
        sieve_est["usvp"]["delta_0"], sieve_est["dec"]["delta_0"], sieve_est["dual"]["delta_0"],
    )


def mlwe_delta_for_gaussian_error(stddev, module_rank, degree, logq):
    lwe_dimension = module_rank * degree
    q = 2**logq
    alpha = alphaf(sigmaf(stddev), q)

    enum_est = estimate_lwe(lwe_dimension, alpha, q, reduction_cost_model=BKZ.enum)
    sieve_est = estimate_lwe(lwe_dimension, alpha, q, reduction_cost_model=BKZ.sieve)
    return max(
        enum_est["usvp"]["delta_0"], enum_est["dec"]["delta_0"], enum_est["dual"]["delta_0"],
        sieve_est["usvp"]["delta_0"], sieve_est["dec"]["delta_0"], sieve_est["dual"]["delta_0"],
    )


def delta_threshold(security_level):
    if security_level == 128:
        return 1.0045
    if security_level == 192:
        return 1.0029
    if security_level == 256:
        return 1.0023
    raise ValueError("unsupported security level")


def find_mlwe_rank_for_uniform_secret(bar_nu, degree, logq, security_level, start_rank):
    rank = start_rank
    threshold = delta_threshold(security_level)
    delta = 2
    while delta > threshold:
        rank += 1
        delta = mlwe_delta_for_uniform_secret(bar_nu, rank, degree, logq)
    return rank


def find_mlwe_rank_for_gaussian_error(stddev, degree, logq, security_level, start_rank):
    rank = start_rank
    threshold = delta_threshold(security_level)
    delta = 2
    while delta > threshold:
        rank += 1
        delta = mlwe_delta_for_gaussian_error(stddev, rank, degree, logq)
    return rank


def gaussian_parameter_for_binary_secret(degree, m, n):
    return sqrt(2) * sqrt(log(2 * (degree * (m + n)) * (1 + 2**(1 + SECURITY_LEVEL))) / pi)


def find_prime_near_power_of_two(logq):
    q = 2**logq + 1
    while True:
        if is_prime(q):
            return ZZ(q)
        q -= 8


def mmpke_at(logq):
    m = find_mlwe_rank_for_uniform_secret(
        BAR_NU, DEGREE, logq, SECURITY_LEVEL, INITIAL_MLWE_RANK
    )
    sigma = gaussian_parameter_for_binary_secret(DEGREE, m, m)
    sigma_0 = 2 * sqrt(sigma**2 + 1)
    stddev_0 = float(sigma / sqrt(2 * pi))
    n = find_mlwe_rank_for_gaussian_error(
        stddev_0, DEGREE, logq, SECURITY_LEVEL, INITIAL_MLWE_RANK
    )
    gamma_0 = LNP22_SLACK * sqrt((n + m) * DEGREE)
    binary_bound = NUM_RECIPIENTS * (n + m) * (DEGREE * NU)**2
    sigma_1 = 2 * sqrt(binary_bound) * sqrt(sigma**2 + 1)
    gamma_1 = LNP22_SLACK * sqrt(
        NUM_RECIPIENTS * DEGREE * (sigma_1 * REJECTION_TAIL)**2
        + 2 * DEGREE * (m * DEGREE)**2
    )
    dec_error = (
        (n + m) * DEGREE * NU * sigma_0 * REJECTION_TAIL * gamma_0
        + gamma_1
    )
    # largest T with dec_error*(T+1) < 2^logq/(4T+4) and 2^logq >= 2^k (2T+1)
    T = 0
    while dec_error * (T + 2) < 2**logq / (4 * (T + 1) + 4) and 2**logq >= 2**AMOUNT_BITS * (2 * (T + 1) + 1):
        T += 1
    return {
        "logq": logq, "q_example": find_prime_near_power_of_two(logq),
        "d": DEGREE, "N": NUM_RECIPIENTS, "T": T, "n": n, "m": m,
        "dec_error": dec_error, "sigma_0": sigma_0, "sigma_1": sigma_1,
        "stddev_0": sigma_0 / sqrt(2 * pi), "stddev_1": sigma_1 / sqrt(2 * pi),
    }


def choose_ref_ah_mmpke_parameters():
    if FIXED_LOG_Q is not None:
        return mmpke_at(FIXED_LOG_Q)
    logq = max(INITIAL_LOG_Q, AMOUNT_BITS + 2)
    while True:
        p = mmpke_at(logq)
        if p["T"] >= 1:
            return p
        logq += 1


def print_size_summary(params):
    d = params["d"]
    logq = params["logq"]
    m = params["m"]
    n = params["n"]
    N = params["N"]

    ct0_kb = float(d * logq * m) / 8 / 1024
    cti_kb = float(d * logq) / 8 / 1024
    single_ct_kb = float(d * logq * (m + 1)) / 8 / 1024
    total_ct_kb = float(d * logq * (m + N)) / 8 / 1024
    pp_kb = float(d * logq * n**2) / 8 / 1024
    pk_kb = float(d * logq * n) / 8 / 1024

    print("Lether Ref-AH mmPKE parameter summary")
    print("-------------------------------------")
    print("security level       =", SECURITY_LEVEL)
    print("degree d             =", d)
    print("recipients N         =", N)
    print("amount bits k         =", AMOUNT_BITS)
    print("evaluation level T   =", params["T"], "(largest T at this logq)")
    print("log2(q)              =", logq)
    print("example prime q      =", params["q_example"])
    print("module rank n        =", n)
    print("module rank m        =", m)
    print("log2(dec error)      =", round(log(params["dec_error"], 2), 5))
    print("sigma_0              =", round(params["sigma_0"], 3))
    print("sigma_1              =", round(params["sigma_1"], 3))
    print("stddev_0             =", round(params["stddev_0"], 3))
    print("stddev_1             =", round(params["stddev_1"], 3))
    print("")
    print("Size estimates")
    print("--------------")
    print("|c| / ct_0           =", round(ct0_kb, 3), "KB")
    print("|c_i|                =", round(cti_kb, 3), "KB")
    print("single ciphertext    =", round(single_ct_kb, 3), "KB")
    print("total |ct|           =", round(total_ct_kb, 3), "KB")
    print("public parameters    =", round(pp_kb, 3), "KB")
    print("public key           =", round(pk_kb, 3), "KB")


configure_estimator_logging(VERBOSE_ESTIMATOR)
print_size_summary(choose_ref_ah_mmpke_parameters())
