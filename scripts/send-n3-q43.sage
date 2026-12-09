# C2.1c-2 step 4: Send with N = 3 parts at log q 43 (k = 32). Parameters
# from c2-mmpke-params.sage 3 32 43: m = 28, n = 25, stddev_0 = 6.362,
# stddev_1 = 5134.09, the script's largest T = 24; t = 23 by the plan's
# rule (t + 1)^2 < 2^(log q - 33.75) (C2.1c step 4), t >= 16, and
# q >= 2^32 (2t + 1). lambda2 = ceil(128 / 43) = 3, as at log q 46.
# Run from scripts/: sage send-n3-q43.sage > ../demos/send-n3-q43/params.h
num_rec = 3
eval_t = 23
r_stddev = 6.362
y_stddev = 5134.09
m_rows = 28
n_cols = 25
q_target_log2 = 43
if not 'q_' in globals():
    q_ = 8796093022933    # the prime the tbox codegen picks for this relation (first pass with a guess)
load("c2-send-codegen.sage")
