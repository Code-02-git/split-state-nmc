CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Werror -std=c11 -D_POSIX_C_SOURCE=200809L
LDLIBS  := -lcrypto
LIBSRC  := src/primitives.c src/pi_ro.c src/pi_ae.c src/pi_g.c
LIBOBJ  := $(LIBSRC:.c=.o)
TOOLS   := nmc_test nmc_attack nmc_bench nmc_kat nmc_fuzz example

all: libnmc.a $(TOOLS)
libnmc.a: $(LIBOBJ)
	ar rcs $@ $^
src/%.o: src/%.c include/nmc.h src/prim.h
	$(CC) $(CFLAGS) -c -o $@ $<
%: tools/%.c libnmc.a tools/common.h include/nmc.h src/prim.h
	$(CC) $(CFLAGS) -o $@ $< libnmc.a $(LDLIBS)

check: all
	./nmc_test && ./nmc_fuzz 20000 && ./nmc_attack 5000 && ./example && python3 python/kat_crosscheck.py ./nmc_kat 60 > kat.log && tail -1 kat.log
asan:
	$(MAKE) clean && $(MAKE) CFLAGS="-g -O1 -Wall -Wextra -Werror -std=c11 -D_POSIX_C_SOURCE=200809L -fsanitize=address,undefined" LDLIBS="-lcrypto -fsanitize=address,undefined" all
	./nmc_test && ./nmc_fuzz 2000 && ./nmc_attack 200 && ./example && python3 python/kat_crosscheck.py ./nmc_kat 20 > kat.log && tail -1 kat.log
	$(MAKE) clean
bench: all
	./nmc_bench
clean:
	rm -f $(LIBOBJ) libnmc.a $(TOOLS) kat.log
.PHONY: all check asan bench clean
