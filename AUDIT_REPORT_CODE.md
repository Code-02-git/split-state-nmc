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
- **Spec vs code:** all three schemes match Section 8 and Figs. 1-3 of the paper
  (domain labels, codeword layouts, CTR IV = sigma, cascade MAC, length checks,
  constant-time comparisons, key wiping).
- **Anonymity:** no names, e-mails, usernames or home paths in sources,
  results or git metadata (commit author "Anonymous").

## Second pass (manual line-by-line review)

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| 9 | Low | `nmc_attack` always exited 0, so a regression (e.g. Pi_AE becoming attackable) would not fail `make check`. | Exits non-zero unless Pi_G gives 5000/0 hits and Pi_AE / Pi_RO give 0/0. |
| 10 | Low | Fuzzer counted a corrupted codeword only if it decoded to a *different* message; it also drew both wrong lengths from one random byte (256 combinations). | Any acceptance of a corrupted codeword now counts as a failure; lengths drawn independently from 16-bit values. |
| 11 | Low | Public deterministic encoders `nmc_ro_right` / `nmc_ae_right` lacked the `NMC_MAX_MSG` check that `enc` has. | Check added. |
| 12 | Info | Masked plaintext buffer in `nmc_g_right` freed without wiping. | `nmc_wipe` before `free`. |
| 13 | Info | API contract (no buffer aliasing; encoders abort, decoders return bottom) was undocumented. | Documented in `nmc.h`. |
| 14 | Info | `make asan` left sanitizer-built binaries, which a later `make` would treat as up to date. | `make asan` cleans up after itself. |
| 15 | Info | KAT never exercised CTR counter wrap-around or an all-zero key. | Three fixed edge cases added (sigma = ff..ff, ff..fe, 00..00; zero key); a separate check confirmed the 128-bit big-endian counter wraps identically to a manual ECB computation. |

Verified correct on review: domain-separated hashing with fixed-length fields
(injective concatenation), decoders check lengths before any arithmetic (no
overflow), tags and fingerprints compared in constant time, plaintext written
only after both checks pass, key material wiped, every OpenSSL return value
checked, CTR initial block = sigma as in the paper, cascade input `sigma || e`
always at least one block for Pi_AE.

Re-run after the second pass: `make check` (tests, fuzz 20,000, attack 5,000,
example, KAT 60 + 3 edge cases: ALL MATCH), `make asan`, Valgrind on all four
tools, gcc `-fanalyzer`, `clang --analyze`, gcc `-Wpedantic -Wconversion
-Wshadow -Wcast-qual` and a clang build: all clean. `python/experiments.py`
re-run reproduces the paper's figures (attack advantage 1.0 / 0.0 / 0.0;
Pi_RO 6.4x faster than Pi_G in Python at 4 KiB and 64 KiB).

Outputs: `results/check_output.txt`, `results/sanitizers_output.txt`.

## Third pass (2026-12-23)

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| 16 | Medium | `legacy/nmc_singlefile.c` still had finding 1: for an empty message, Pi_G printed a right half whose tag is the AE key. The library was already guarded. | Pi_G rejects empty messages in `g_right` and `g_dec`. |
| 17 | Medium | The wrong-length part of `nmc_fuzz` used random codewords, which the tag rejects anyway, so it could not notice a missing length check. | It now cuts or extends honest codewords. |
| 18 | Low | `nmc_test` tried halves one byte short, but not one byte long. | Both are tested, and a right half rebuilt under the same left half must decode. |
| 19 | Low | `python/experiments.py` crashed on systems without `model name` in `/proc/cpuinfo` (macOS, ARM). | Falls back to `platform`. |
| 20 | Info | Return value of `EVP_CIPHER_CTX_set_padding` was not checked. | Checked. |
| 21 | Info | README passed a file name where `experiments.py` expects a directory; tools were not rebuilt after a header change; `make asan` skipped the C-vs-Python cross-check. | Corrected. |

No codeword changes, and no figure in the paper changes.
