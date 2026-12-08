# C2 (c2-port): Send with N = 3 parts (sender, destination, issuer), no ring
# and no linkable tag. Parameters from c2-mmpke-params.sage 3 32 46:
# T = 68, stddev_0 = 6.364, stddev_1 = 5279.217, n = 26, m = 30.
# Run from scripts/: sage send-n3.sage > ../demos/send-n3/params.h
num_rec = 3
eval_t = 68
r_stddev = 6.364
y_stddev = 5279.217
load("c2-send-codegen.sage")
