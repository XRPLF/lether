.PHONY: all clean

LAZER_DIR = ../..

# Port (c2-port): HEXL is linked only on x86-64; elsewhere the library uses
# the C NTT in src/ntt.c. LDFLAGS and EXTRA_CFLAGS let the caller name where
# GMP and MPFR live.
UNAME_M := $(shell uname -m)
ifneq ($(filter x86_64 amd64,$(UNAME_M)),)
LAZER_PORTABLE ?= 0
else
LAZER_PORTABLE ?= 1
endif

ifeq ($(LAZER_PORTABLE),1)
HEXL_LIBS =
else
HEXL_LIBS = ../../third_party/hexl-development/build/hexl/lib/libhexl.a -lstdc++
endif

LIBS = $(LAZER_DIR)/liblazer.a -lmpfr -lgmp -lm $(HEXL_LIBS) #XXX
CFLAGS = -Wall -Wextra -Wshadow -Wundef -Wno-unused-variable -O3 -g $(EXTRA_CFLAGS)

all: Lether-demo

Lether-demo: params.h Lether-demo.c $(LAZER_DIR)/liblazer.a
	$(CC) $(CFLAGS) -I$(LAZER_DIR) -o $@ Lether-demo.c $(LDFLAGS) $(LIBS)


clean:
	rm -f Lether-demo
