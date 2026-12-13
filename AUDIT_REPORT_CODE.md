# Code audit report (impl/)

Scope: C library (`include/`, `src/`), tools (`tools/`), Python reference
(`python/`), legacy single-file C, Makefile, README, CI, licence.
Date: 2026-12-14.

## Findings and fixes

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| 1 | Medium | `Pi_G` with an empty message: the cascade MAC over an empty input outputs its key, so the codeword would leak the key. | `pi_g.c` rejects `n == 0`; Python `ConfNMC` raises `ValueError`; tests/KAT skip `n = 0` for Pi_G; documented in `nmc.h`. |
| 2 | Medium | No upper bound on message length in enc/dec (length arithmetic could overflow on huge inputs). | `NMC_MAX_MSG = 1 MiB`; all three codes check `n <= NMC_MAX_MSG` in enc and dec. |
| 3 | Low | `make check` piped `kat_crosscheck` into `tail`, so a KAT mismatch did not fail the build. | Output goes to `kat.log`; exit status is checked, then the summary line is printed. |
| 4 | Low | clang `--analyze`: `v` possibly uninitialised in `nmc_kat.c`. | `unsigned v = 0`. |
| 5 | Low | `nmc_die` not marked no-return (analyzer false paths). | `_Noreturn`. |
| 6 | Info | Implicit integer-to-double conversions in `nmc_bench.c`. | Explicit casts. |
| 7 | Info | No fuzzer for malformed inputs. | New `tools/nmc_fuzz.c` (random codewords, wrong lengths, corrupted honest codewords), run in `make check`. |
| 8 | Info | LICENSE, `.gitignore`, CI existed only in the repo copy. | Added to `impl/`. |

No finding affects the paper's claims: the attack result (Pi_G advantage 1.0,
Pi_RO / Pi_AE 0.0) and the C/Python byte-for-byte agreement are unchanged.

## Checks run (all pass after fixes)

- **Static:** gcc `-fanalyzer` (0 warnings); gcc `-Wpedantic -Wconversion -Wshadow ...` (clean);
  clang `-Weverything` and `clang --analyze` (clean); build is `-Wall -Wextra -Werror`.
- **Tests (`make check`):** every byte of L and R flipped in each code, decoding
  rejects or returns the same message; fuzz 20,000 per scheme: 0 random codewords
  accepted, 0 wrong-length accepted, 0 corrupted codewords decoded to a different
  message; attack 5,000 trials: Pi_G 1.000, Pi_AE 0.000, Pi_RO 0.000; example OK;
  KAT cross-check C vs Python, 60 trials x 3 codes: ALL MATCH.
- **Sanitizers (`make asan`):** ASan + UBSan, exit 0.
- **Valgrind** on `nmc_test`, `nmc_fuzz`, `nmc_kat`: 0 errors, no leaks.
- **Python:** `experiments.py` (2,000 runs) OK; `entropy_attack.py` advantages
  1.0 / 0.251 / 0.063 / 0.015 / 0.004 for s = 0/2/4/6/8, matching 2^-s.
- **Spec vs code:** all three schemes match Section 8 / Fig. 1 of the paper
  (domain labels, codeword layouts, CTR IV = sigma, cascade MAC, length checks,
  constant-time comparisons, key wiping).
- **Anonymity:** no names, e-mails, usernames or home paths in sources,
  results or git metadata (commit author "Anonymous").

Outputs: `results/check_output.txt`, `results/sanitizers_output.txt`.
