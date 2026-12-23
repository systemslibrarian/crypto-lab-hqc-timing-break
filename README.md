# crypto-lab-hqc-timing-break

## What It Is

A classroom model inspired by [Dong and Guo’s study of optimized HQC](https://doi.org/10.1007/978-3-032-35398-6_8). They identified secret-dependent control flow introduced by compiler optimization in an AVX2 build of HQC’s inner Reed–Muller decoder. Their cache-timing experiment used a co-located observer and shared library pages. The timing measurements exposed noisy clues about an internal decoder value. The paper’s Soft Information Set Decoding (Soft-ISD) used those clues in key recovery under a code constraint.

The browser compares simple majority with **LLR-weighted repetition decoding** on synthetic bits. Its chart shows a simplified direct-bit channel and its decoder only sums log odds across copies of each bit. The demonstration illustrates how unequal reliability can affect a vote. It uses neither the paper’s decoder-state predicate nor its Soft-ISD key recovery.

In the **Challenge**, students write the vote themselves in Python. Their program recovers 32 secret bits from simulated cache probes. They measure how often a majority vote and a weighted vote succeed on the same counts, and how the same program does on the constant-time binary.

## When to Use It

- **Teaching "constant-time source ≠ constant-time binary"** — the canonical, concrete example of an optimizer reintroducing a side channel the source had removed.
- **Explaining Flush+Reload** — show how a shared cache line becomes a one-bit oracle, and how averaging many probes beats measurement noise.
- **Motivating binary-level verification** — argue for checking the compiled artifact (and gating it in CI) across compilers and flags, not just reviewing the C.
- **Comparing votes with uneven reliability** — the classroom weighting can help when a few strongly supported reads disagree with several ambiguous reads.
- **Do NOT treat this as a working HQC exploit** — it is a teaching simulation with an abstract cache model and tiny parameters.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hqc-timing-break](https://systemslibrarian.github.io/crypto-lab-hqc-timing-break/)**

Choose the number of toy bits and repeats, then predict how majority and weighted voting will compare. The chart plots simulated hit rates. Focus a bar to trace a position through the simplified model. The weighted-vote disclosure shows the signed log-odds contributions and their sum. Weights can improve a particular vote, and the two decoders can also agree or favor majority.

The noise settings select a synthetic mixture and are not a hardware timing calibration. In the constant-time model every observation is identical; even a high score from guessing all ones carries no information about the bits. Changing a setting retires the old result until the next run.

## Challenge: Recover 32 Secret Bits in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-hqc-timing-break/#challenge) lets
students write and run Python in the page. It has one exercise at advanced level.

Every game makes a new secret of 32 bits. Each bit is copied to 45 positions of a toy codeword,
1,440 positions in all. Each position gets its own misread chance from the lab's model with
Cache noise 0.30 and Noise unevenness 0.75, fixed for the whole game. About 3 in 4 positions
share a busy cache line, where a read is wrong with a chance between 0.47 and 0.50. The others
sit on a quiet line, where a read is never wrong with these settings.

| The program calls | It receives |
| --- | --- |
| `oracle.probe_optimized(rounds)` | for each of the 1,440 positions, how many of `rounds` new reads were cache hits on the leaking binary |
| `oracle.probe_constant_time(rounds)` | the same on the constant-time binary, where every read is a hit |
| `oracle.info()` | the sizes and settings of the game (free, up to 8 calls) |

A game allows 15 rounds on both binaries together, and one round reads every position once.
`recover(oracle)` returns a list of 32 numbers, each 0 or 1, with bit 0 first. A game is won only
when all 32 bits are right. An exception, a wrong call, more than 15 rounds, a wrong return type
or a timeout stops the run as an error and is never counted as a win.

Predicted results, from the lab's channel model (exact binomial sums, and a simulation of
20,000 whole games):

- The worked solution is the lab's weighted vote: for each bit it adds `log(p / (1 - p))` over the
  45 positions, where `p` is the share of hits kept between 0.001 and 0.999. It loses about
  1 game in 45,000.
- A majority vote on the same counts, in which every position says 0 or 1, wins about 65 games
  in 100 (65.4%). It would need about 500 rounds to win 9,999 games in 10,000, more than 30 times
  as many probes.
- Adding up all hits of a bit also keeps the counts. It is a weighted vote too, in which each
  position counts with its hits minus 7.5 (half of its 15 reads), and it wins about 999 games
  in 1,000 (99.93%).
- The starter answers 0 for every bit. The worked solution on the constant-time binary answers 1
  for every bit. Each wins only for one secret in 2^32, about 1 game in 4 billion.

The channel is the lab's own `makeMessage`, `drawFlipProb` and `probeRate` in `src/engine.ts`,
driven by the browser's cryptographic generator. The rules of the game are in
`src/challenge/weighted-vote.ts`. Python runs in the browser with Pyodide, which is served from
this site and is loaded only after the first run.

**Python kit.** The panel links to `hqc-timing-break-python-kit.zip`, which plays the same game
on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **Optimizer rewrites a branchless select into a branch** — the root cause here; the source is constant-time but the emitted binary is not.
- **Secret-dependent memory access** — even with flat wall-clock time, a data-dependent cache line is observable via Flush+Reload, Prime+Probe, or Evict+Time.
- **Trusting source-level review** — "this function is constant-time" describes the C, not the machine code a given compiler/flag combination produces.
- **Single-toolchain testing** — a different compiler or `-O` level can reintroduce the leak; constant-timeness is a property of each shipped binary.
- **Assuming PQC math implies PQC safety** — a hard code/lattice problem does nothing to stop a side channel that ignores the math entirely.

## Real-World Usage

- **HQC standardisation** — NIST selected HQC in 2025 as a code-based KEM for algorithmic diversity alongside lattice-based ML-KEM; its implementation security is under active scrutiny.
- **Binary-level constant-time verification** — run timing tests or static analysis on the shipped artifact for each supported compiler version, target architecture and optimization configuration. [The CTGREP study](https://opencryptology.org/2026/2653) examined seven cryptographic libraries across three Clang versions, six target platforms and thousands of compiler configurations.
- **Optimization barriers** — `value-barrier` helpers, `volatile`, and inline-asm fences that stop the optimizer from inferring a mask is boolean and rewriting the select.
- **Flush+Reload hardening** — cache partitioning, constant-time gadgets, and avoiding secret-indexed memory, the standard responses to shared-cache side channels.
- **Soft Information Set Decoding (Soft-ISD)** — the separate key-recovery analysis described in the paper.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hqc-timing-break
cd crypto-lab-hqc-timing-break
npm install
npm run dev
```

Vite + TypeScript, zero runtime dependencies. `src/engine.ts` generates synthetic observations and compares majority with an LLR-weighted repetition vote; `src/data.ts` holds the source/compiled diff, the attack steps, the HQC leak timeline, and the defenses; `src/ui.ts` is the interactive lab. Dark mode follows your OS preference on first load and is toggleable + persisted. The UI is mobile-first, keyboard-accessible (skip link, visible focus, ARIA labels), and respects `prefers-reduced-motion`, `forced-colors`, and print.

`npm run build` type-checks and produces a production build to `dist/`. GitHub Pages deployment runs on every push to `main` via `.github/workflows/deploy.yml` (build → upload artifact → deploy).

## Build & Verify

```bash
npm test                          # Python kit tests and unit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser, accessibility and Challenge tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **45 unit tests**, 11 of them for the Challenge.
- **15 tests for the Python kit**, which has its own separate Python version of the channel
  and of the rules.
- **34 browser tests**, 16 of them for the Challenge. They run real Python in the page, and
  the accessibility gate checks the panel after a finished run and after an error.
- **44 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/weighted-vote.json` holds channel draws, log odds, an example bit and the
predicted success rates that the page and the kit must both reproduce. A separate script
computed them from the written channel model, not with this lab's code.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original HQC paper.** Carlos Aguilar Melchor, Olivier Blazy, Jean-Christophe Deneuville, Philippe Gaborit, Gilles Zémor. Efficient Encryption From Random Quasi-Cyclic Codes. IEEE Transactions on Information Theory 64(5), 2018, pp. 3927-3943. [doi:10.1109/tit.2018.2804444](https://doi.org/10.1109/tit.2018.2804444). The paper that introduced HQC: encryption based on decoding random quasi-cyclic codes in the Hamming metric, with an IND-CPA security proof and an analysis of decryption failures. Start here for the scheme that the HQC attacks below target.
- **Timing attack on HQC's BCH decoder.** Guillaume Wafo-Tapa, Slim Bettaieb, Loïc Bidoux, Philippe Gaborit, Etienne Marcatel. A Practicable Timing Attack Against HQC and its Countermeasure. Advances in Mathematics of Communications 16(3), pp. 621-642; published online 2020. [doi:10.3934/amc.2020126](https://doi.org/10.3934/amc.2020126). A chosen-ciphertext timing attack that recovers the HQC secret key because the running time of the BCH decoder depends on the weight of the error, with a constant-time BCH decoder as the countermeasure: the 2020 entry of How HQC Got Here.
- **Original Flush+Reload paper.** Yuval Yarom, Katrina Falkner. FLUSH+RELOAD: A High Resolution, Low Noise, L3 Cache Side-Channel Attack. 23rd USENIX Security Symposium, 2014; first circulated as IACR ePrint 2013/448. [IACR ePrint 2013/448](https://eprint.iacr.org/2013/448). Introduces Flush+Reload, which watches a victim's accesses to memory pages it shares with the spy through the last-level cache, so the two need not share a CPU core. The Flush+Reload Oracle exhibit and the Challenge's cache probes model this measurement.
- **Cache-timing attack on HQC.** Senyang Huang, Rui Qi Sim, Chitchanok Chuengsatiansup, Qian Guo, Thomas Johansson. Cache-Timing Attack Against HQC. IACR Transactions on Cryptographic Hardware and Embedded Systems 2023(3), 2023, pp. 136-163. [doi:10.46586/tches.v2023.i3.136-163](https://doi.org/10.46586/tches.v2023.i3.136-163). The first chosen-ciphertext cache-timing attacks on the HQC reference implementation: a leak while two vectors are generated gives a plaintext-checking oracle, shown with Flush+Reload and with Prime+Probe on Intel SGX, and the key is recovered from about 53,857 traces on average. It is the 2023 entry of How HQC Got Here.
- **Cache-timing attack on optimized HQC.** Haiyue Dong, Qian Guo. Breaking Optimized HQC: The First Cache-Timing Full Decryption Oracle Key-Recovery Attack in Post-Quantum Cryptography. Advances in Cryptology – CRYPTO 2026, Springer, 2026, pp. 224-255. [doi:10.1007/978-3-032-35398-6_8](https://doi.org/10.1007/978-3-032-35398-6_8). The attack behind this lab: a cache-timing full-decryption oracle against an optimized HQC implementation, used to recover the secret key. The Flush+Reload Oracle exhibit and the Challenge are classroom models inspired by it, on synthetic bits.
- **How compilers break constant-time code.** Moritz Schneider, Daniele Lain, Ivan Puddu, Nicolas Dutly, Srdjan Čapkun. Breaking Bad: How Compilers Break Constant-Time Implementations. Proceedings of the 20th ACM Asia Conference on Computer and Communications Security (ASIA CCS 2025), 2025, pp. 1690-1706. [doi:10.1145/3708821.3733909](https://doi.org/10.1145/3708821.3733909). Shows how compiler optimizations undo defensive constant-time code, such as choosing between two values with arithmetic instead of a secret-dependent branch, and, in a large study of hardened cryptographic libraries on x86, ARM, RISC-V and MIPS targets, finds compiler-induced secret-dependent operations in some of them: the lesson of Same Source, Two Binaries and Keeping the Binary Honest.
- **Constant-time implementation verification.** José Bacelar Almeida, Manuel Barbosa, Gilles Barthe, François Dupressoir, Michael Emmi. Verifying Constant-Time Implementations. 25th USENIX Security Symposium, 2016, pp. 53-70. [Official proceedings entry](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/almeida). The published defensive verification method for constant-time software implementations.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [HQC Timing](https://systemslibrarian.github.io/crypto-lab-hqc-timing/)
- [HQC Vault](https://systemslibrarian.github.io/crypto-lab-hqc-vault/)
- [KyberSlash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)
- [Lattice Fault](https://systemslibrarian.github.io/crypto-lab-lattice-fault/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
