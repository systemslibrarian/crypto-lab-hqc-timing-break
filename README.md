# crypto-lab-hqc-timing-break

## What It Is

A classroom model inspired by [Dong and Guo’s study of optimized HQC](https://doi.org/10.1007/978-3-032-35398-6_8). They identified secret-dependent control flow introduced by compiler optimization in an AVX2 build of HQC’s inner Reed–Muller decoder. Their cache-timing experiment used a co-located observer and shared library pages. The timing measurements exposed noisy clues about an internal decoder value. The paper’s Soft Information Set Decoding (Soft-ISD) used those clues in key recovery under a code constraint.

The browser compares simple majority with **LLR-weighted repetition decoding** on synthetic bits. Its chart shows a simplified direct-bit channel and its decoder only sums log odds across copies of each bit. The demonstration illustrates how unequal reliability can affect a vote. It uses neither the paper’s decoder-state predicate nor its Soft-ISD key recovery.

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

## Related Demos

- [crypto-lab-hqc-timing](https://systemslibrarian.github.io/crypto-lab-hqc-timing/) — HQC's BCH-decoder timing oracle, the constant-time sibling of this cache attack.
- [crypto-lab-hqc-vault](https://systemslibrarian.github.io/crypto-lab-hqc-vault/) — the HQC KEM whose optimized decoder this attack targets.
- [crypto-lab-kyberslash](https://systemslibrarian.github.io/crypto-lab-kyberslash/) — a timing attack on ML-KEM from variable-time division, the same class of implementation bug.
- [crypto-lab-lattice-fault](https://systemslibrarian.github.io/crypto-lab-lattice-fault/) — fault-injection key recovery against ML-KEM/ML-DSA, another implementation-level PQC break.
- [crypto-lab-timing-oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/) — the general timing/cache side-channel pattern this attack is an instance of.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **Constant-time implementation verification.** José Bacelar Almeida, Manuel Barbosa, Gilles Barthe, François Dupressoir, Michael Emmi. Verifying Constant-Time Implementations. 25th USENIX Security Symposium, 2016, pp. 53-70. [Official proceedings entry](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/almeida). The published defensive verification method for constant-time software implementations.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
