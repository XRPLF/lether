# C2 (c2-port): Send with N = 4 parts (sender, destination, issuer, auditor),
# no ring and no linkable tag. Parameters from c2-mmpke-params.sage 4 32 46:
# T = 68, stddev_0 = 6.364, stddev_1 = 6095.915, n = 26, m = 30.
# Run from scripts/: sage send-n4.sage > ../demos/send-n4/params.h
num_rec = 4
eval_t = 68
r_stddev = 6.364
y_stddev = 6095.915
load("c2-send-codegen.sage")
