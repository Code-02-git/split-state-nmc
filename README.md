# Split-state non-malleable codes: reference implementation

Supplementary code for the submission "Revisiting AE-Based Split-State Non-Malleable Codes".

| Code | Left half L | Right half R | Overhead (tau = 128) |
|---|---|---|---|
| Pi_RO | k (32 B) | sigma (16) . m xor G(k,sigma) . H(k,sigma,c) (16) | 512 bits |
| Pi_AE | k (65 B) . rho (16) | sigma (16) . AES-CTR . Cascade tag (16) . SHA-256 fingerprint (32) | 1160 bits |
| Pi_G  | r (16) . k0 (77) | CFB ciphertext . tag (16) . h1 (16) | 1000 bits (attack demo only) |

## Layout
    include/nmc.h        public API (nmc_scheme: enc, dec, right_len, ...)
    src/primitives.c     SHA-256, SHAKE-256, AES-128 CTR/CFB, cascade MAC (OpenSSL 3 EVP)
    src/pi_ro.c          random-oracle code Pi_RO
    src/pi_ae.c          revised AE-based code Pi_AE
    src/pi_g.c           earlier code Pi_G (right half deterministic in (L, m))
    tools/nmc_test.c     round-trip, bit flip in every byte of L and R, wrong lengths
    tools/nmc_attack.c   tampering attack of Proposition 1
    tools/nmc_bench.c    median encode/decode time
    tools/nmc_kat.c      fixed-coin encoder for cross-checking
    tools/nmc_fuzz.c     robustness: random, wrong-length and corrupted codewords
    tools/example.c      minimal usage example
    legacy/              single-file version used for the C timings in the paper
    results/             raw outputs behind the paper's tables
    python/              Python reference (schemes.py), experiments, lower-bound
                         experiment, and byte-for-byte cross-check against C

## Build and run (Linux, OpenSSL 3 development headers)
    make            # libnmc.a and the tools, -Wall -Wextra -Werror
    make check      # tests, fuzzing, attack (5000 trials), example, C-vs-Python cross-check
    make asan       # rebuild with AddressSanitizer + UBSan and run tests
    make bench      # timing
    python3 python/experiments.py out 5000     # Python experiments (Tables in Sect. 8)
    python3 python/entropy_attack.py out.json  # 2^-s lower-bound experiment

Expected `make check` output: all tests passed; attack advantage 1.000 against Pi_G and
0.000 against Pi_AE and Pi_RO (`nmc_attack` exits non-zero otherwise); "60 trials + 3 edge cases x 3 codes: ALL MATCH".

## Where the paper's numbers come from
    Attack and lower-bound tables   results/results.json, results/entropy_attack.json
                                    (python/experiments.py, python/entropy_attack.py)
    C timings and C attack counts   results/c_singlefile_run/ (legacy/nmc_singlefile.c:
                                    gcc -O2 -o nmc legacy/nmc_singlefile.c -lcrypto)
    Cross-check and checks          results/check_output.txt (this library)
The library in src/ is a modular refactoring of legacy/nmc_singlefile.c and produces
byte-identical codewords (checked by python/kat_crosscheck.py).

## Notes
Pi_G is defined for non-empty messages only (its MAC on an empty ciphertext would
output its key). Messages are limited to NMC_MAX_MSG = 1 MiB.

Research code: secret comparisons are constant time, but the code is not hardened
against side channels or fault injection. Pi_G is insecure and included only to
reproduce the attack. Timings vary between runs and machines.
