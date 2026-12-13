# Split-state non-malleable codes: reference implementation

Code accompanying the paper *"Revisiting AE-Based Split-State Non-Malleable Codes"*.
It implements three split-state codes in C (OpenSSL 3) and Python, and reproduces every 
experiment in the paper.

| Code | Left half L | Right half R | Overhead (tau = 128) | Status |
|---|---|---|---|---|
| **Pi_RO** | k (32 B) | sigma (16) . m xor G(k,sigma) . H(k,sigma,c) (16) | 512 bits | secure in the random-oracle model |
| **Pi_AE** | k (65 B) . rho (16) | sigma (16) . AES-CTR ct . cascade tag (16) . SHA-256 fingerprint (32) | 1160 bits | secure under the paper's stated assumptions |
| **Pi_G**  | r (16) . k0 (77) | CFB ct . tag (16) . h1 (16) | 1000 bits | **broken**: attack demo only |

---

## 1. Quick start

Works on **Ubuntu 22.04 or later** (CI runs on 24.04) and Debian 12 or later, which ship
OpenSSL 3. Ubuntu 20.04 and older ship OpenSSL 1.1.1 and will not compile this code; see
"Older systems" below.

```sh
# Ubuntu 22.04+ / Debian 12+
sudo apt-get install -y build-essential libssl-dev python3 python3-cryptography

git clone <repository URL>
cd <repository folder>
make          # builds libnmc.a and the tools (-Wall -Wextra -Werror)
make check    # runs every test; the last line should be "... ALL MATCH"
```

On macOS (Homebrew): `brew install openssl@3 && pip3 install cryptography`, then build with

```sh
make CFLAGS="-O2 -std=c11 -D_POSIX_C_SOURCE=200809L -I$(brew --prefix openssl@3)/include" \
     LDLIBS="-L$(brew --prefix openssl@3)/lib -lcrypto"
```

Older systems (e.g. Ubuntu 20.04): install OpenSSL 3 separately (for example from source
with `./Configure --prefix=/opt/openssl3 && make && sudo make install`), then build with

```sh
make CFLAGS="-O2 -std=c11 -D_POSIX_C_SOURCE=200809L -I/opt/openssl3/include" \
     LDLIBS="-L/opt/openssl3/lib64 -Wl,-rpath,/opt/openssl3/lib64 -lcrypto"
```

(use `lib` instead of `lib64` if that is where the library was installed). The Python
cross-check also needs `pip3 install cryptography` if the system package is too old.

## 2. Requirements

| Tool | Version tested | Needed for |
|---|---|---|
| gcc or clang, make | gcc 13.3, clang 18.1 | C library and tools |
| OpenSSL 3 development headers (`libssl-dev`) | 3.0.13 | all C code |
| Python 3 with `cryptography` | Python 3.13 | Python code and the C-vs-Python cross-check |
| valgrind (optional) | 3.22 | memory checks |

## 3. Make targets

| Command | What it does | Time |
|---|---|---|
| `make` | builds `libnmc.a` and all tools | seconds |
| `make check` | unit tests, fuzzer (20,000 inputs per code), attack (5,000 trials per message), example, C-vs-Python cross-check | about 1 min |
| `make asan` | rebuilds with AddressSanitizer + UBSan, runs the tests, then cleans up | about 1 min |
| `make bench` | median encode / decode times, 16 B to 64 KiB | about 1 min |
| `make clean` | removes build outputs | |

Every step exits non-zero on failure, including an unexpected attack outcome.

### Expected output of `make check` (abridged)

```
Pi_G (Inscrypt'23)   round-trip, bit-flip (every byte of L and R) and length tests: passed
Pi_AE                round-trip, bit-flip (every byte of L and R) and length tests: passed
Pi_RO                round-trip, bit-flip (every byte of L and R) and length tests: passed
Pi_G (Inscrypt'23)   20000 iterations: random accepted 0, wrong length accepted 0, corrupted accepted 0
...
Attack (Prop. 1), |m| = 64 B, 5000 trials per message
  Pi_G (Inscrypt'23)   m0 -> m*:  5000   m1 -> m*:     0   same*: 0/0   advantage 1.000
  Pi_AE                m0 -> m*:     0   m1 -> m*:     0   same*: 0/0   advantage 0.000
  Pi_RO                m0 -> m*:     0   m1 -> m*:     0   same*: 0/0   advantage 0.000
decode: ok, match: yes
after tampering: rejected (bottom)
60 trials + 3 edge cases x 3 codes (183 right halves compared): ALL MATCH
```

## 4. Running the tools one by one

After `make`:

```sh
./example                # protect a 32-byte secret with Pi_RO, then tamper with it
./nmc_test               # round trip, flip every byte of L and R, wrong lengths
./nmc_fuzz 20000         # random, wrong-length and corrupted codewords
./nmc_attack 5000        # tampering attack of Proposition 1 against all three codes
./nmc_bench              # timing table
./nmc_kat ro K SIGMA M   # right half for fixed coins (hex in, hex out)
./nmc_kat ae K RHO SIGMA M
./nmc_kat g LEFT M
python3 python/kat_crosscheck.py ./nmc_kat 60   # C vs Python, byte for byte
```

## 5. Reproducing the paper's experiments

```sh
python3 python/experiments.py out.json [N]     # attack, generic tampering, Python timings (N trials, default 2000)
python3 python/entropy_attack.py ent.json      # lower-bound experiment: advantage ~ 2^-s
gcc -O2 -o /tmp/nmc legacy/nmc_singlefile.c -lcrypto
/tmp/nmc test; /tmp/nmc attack 5000; /tmp/nmc bench   # C numbers reported in the paper
```

| Paper item | Produced by | Stored output |
|---|---|---|
| Attack and generic-tampering results | `python/experiments.py`, `./nmc_attack` | `results/results.json` |
| Lower-bound table (advantage vs. IV length s) | `python/entropy_attack.py` | `results/entropy_attack.json` |
| Timing table, C columns, and C attack counts | `legacy/nmc_singlefile.c` | `results/c_singlefile_run/` |
| Timing table, Python columns | `python/experiments.py` | `results/results.json` |
| Tests and C-vs-Python cross-check | `make check` | `results/check_output.txt` |
| Sanitizer run | `make asan` | `results/sanitizers_output.txt` |

The library in `src/` is a modular refactoring of `legacy/nmc_singlefile.c` and produces
byte-identical codewords. Timings vary between machines.

## 6. Using the library

```c
#include "include/nmc.h"

uint8_t secret[32] = { /* ... */ };
uint8_t L[NMC_RO_KEY], R[16 + 32 + 16], out[32];

NMC_PI_RO.enc(secret, 32, L, R);                            /* store L and R separately */
int ok = NMC_PI_RO.dec(L, sizeof L, R, sizeof R, 32, out);  /* 1 = ok, 0 = bottom */
```

Compile with `gcc app.c libnmc.a -lcrypto`. Each code is an `nmc_scheme` with `enc`, `dec`,
`left_len` and `right_len(n)`; see `include/nmc.h` and `tools/example.c`.

## 7. Repository layout

```
include/nmc.h          public API
src/primitives.c       SHA-256, SHAKE-256, AES-128 CTR/CFB, cascade MAC (OpenSSL 3 EVP)
src/pi_ro.c            Pi_RO
src/pi_ae.c            Pi_AE
src/pi_g.c             Pi_G (right half deterministic in (L, m))
tools/                 tests, fuzzer, attack, benchmark, known-answer tool, example
python/                Python reference (schemes.py), experiments, cross-check
legacy/                single-file C version used for the paper's C timings
results/               raw outputs behind the paper's tables
AUDIT_REPORT_CODE.md   code audit: findings, fixes and checks
.github/workflows/     CI: build, make check, make asan on Ubuntu 24.04
```

## 8. Notes and limitations

- Pi_G needs a non-empty message (its MAC on an empty ciphertext would output its key).
  Messages are limited to 1 MiB (`NMC_MAX_MSG`).
- Decoders never abort on malformed input; they return 0 (bottom). Buffers must not overlap.
- Research code: tag comparisons are constant time and keys are wiped, but the code is not
  hardened against side channels or fault injection. Pi_G is insecure; do not use it.

## License

MIT, see `LICENSE`.
