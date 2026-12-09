# C2.1c-2: send-n3 through c2-rel-codegen.sage; its output must equal
# ../demos/send-n3/params.h (written by send-n3.sage) byte for byte.
rel_name = "send-n3"
has_enc = 1
enc_col = 'mp'
has_dec = 1
has_binm = 1
has_range = 1
num_rec = 3
eval_t = 68
r_stddev = 6.364
y_stddev = 5279.217
load("c2-rel-codegen.sage")
