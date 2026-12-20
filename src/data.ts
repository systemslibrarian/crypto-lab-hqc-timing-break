// data.ts — narrative content for the HQC compiler-induced cache-timing lab.

export const FACTS = {
	scheme: 'HQC (Hamming Quasi-Cyclic)',
	status: 'NIST-selected code-based KEM (2025)',
	target: 'Official optimized (AVX2) implementation',
	channel: 'Flush+Reload cache side-channel',
	result: 'Cache-timing FD-style oracle in an affected HQC build',
};

// The crux: source-level constant-time, broken by the optimizer.
export interface CodeView {
	label: string;
	tone: 'safe' | 'danger';
	caption: string;
	code: string;
}

export const SOURCE_VIEW: CodeView = {
	label: 'Illustrative C source — constant-time intent',
	tone: 'safe',
	caption:
		'Mask-based conditional select: both candidate values are always read and combined with a bitmask. This source pattern is intended to keep memory access and control flow independent of the secret. Verify that property in the shipped binary.',
	code: `// bit is secret; mask = 0x00 or 0xFF
mask = -(bit & 1);              // 0 -> 0x00, 1 -> 0xFF
out  = (a & mask) | (b & ~mask); // reads BOTH a and b`,
};

export const COMPILED_VIEW: CodeView = {
	label: 'Affected AVX2 build — simplified branch',
	tone: 'danger',
	caption:
		'This sketch shows the effect of a compiler-introduced branch in an affected build. It illustrates the new dependency and is not a disassembly of the HQC decoder.',
	code: `// optimizer rewrites the select into control flow
if (bit) out = a;   // touches cache line for a
else     out = b;   // touches cache line for b
// secret-dependent memory access -> Flush+Reload`,
};

export interface Step {
	num: number;
	title: string;
	body: string;
}

export const STEPS: Step[] = [
	{ num: 1, title: 'Flush', body: 'Attacker evicts the probed cache line from shared library memory (clflush).' },
	{ num: 2, title: 'Decode', body: 'In the affected build, a compiler-introduced branch makes a cache access depend on an internal Reed–Muller decoder value.' },
	{ num: 3, title: 'Reload', body: 'Attacker re-reads the line and times it — fast = it was cached (branch taken), slow = a miss.' },
	{ num: 4, title: 'Interpret', body: 'The paper uses noisy observations of decoder state as inputs to a separate Soft-ISD key-recovery analysis. The classroom exercise compares votes on repeated toy bits.' },
];

export interface TimelineEntry {
	year: string;
	title: string;
	leak: string;
	body: string;
	source?: { label: string; url: string };
}

export const TIMELINE: TimelineEntry[] = [
	{
		year: '2020',
		title: 'BCH decoder weight leak',
		leak: 'Runtime ∝ error weight',
		body: 'Wafo-Tapa et al. showed the non-constant-time BCH decoder’s runtime correlated with the error weight, giving a chosen-ciphertext timing oracle. The fix was a constant-time decoder.',
		source: { label: 'IACR ePrint 2019/909', url: 'https://eprint.iacr.org/2019/909' },
	},
	{
		year: '2023',
		title: 'Cache-timing on vector sampling',
		leak: 'Data-dependent memory',
		body: 'Huang et al. (TCHES 2023) built a plaintext-checking oracle from a cache-timing leak in how the reference implementation samples the two fixed-weight vectors r₁ and e — not in the decoder — and recovered the key with it in about 53,857 traces. Moves the threat from wall-clock timing to the cache.',
		source: { label: 'Huang et al., TCHES 2023', url: 'https://doi.org/10.46586/tches.v2023.i3.136-163' },
	},
	{
		year: '2024',
		title: 'Divide and Surrender',
		leak: 'Variable-time division',
		body: 'Schröder et al. (USENIX) exploited a variable-time CPU division instruction in sampling. The fix: manual Barrett reduction so the step runs in constant time.',
		source: { label: '“Divide and Surrender”, USENIX 2024', url: 'https://www.usenix.org/conference/usenixsecurity24/presentation/schr%C3%B6der' },
	},
	{
		year: '2026',
		title: 'Compiler-induced cache leak',
		leak: 'Optimizer breaks constant-time',
		body: 'Dong & Guo found a compiler-introduced branch in the inner Reed–Muller decoder of an affected AVX2 build. They report a cache-timing full-decryption-style (FD-style) oracle and separate Soft-ISD key recovery. The result motivates verifying constant-time behavior in the shipped binary.',
		source: { label: 'Dong & Guo, CRYPTO 2026', url: 'https://doi.org/10.1007/978-3-032-35398-6_8' },
	},
];

export interface DefenseItem {
	title: string;
	body: string;
	good: boolean;
}

export const DEFENSES: DefenseItem[] = [
	{ good: true, title: 'Verify the binary, not just the source', body: 'Inspect the compiled output (and gate it in CI) for secret-dependent branches and memory accesses — the optimizer can undo source-level constant-time.' },
	{ good: true, title: 'Block harmful optimizations', body: 'Use compiler barriers, volatile/asm fences, or value-barrier helpers so the optimizer cannot infer the mask is a boolean and rewrite the select.' },
	{ good: true, title: 'Constant-time tooling', body: 'Run dynamic/static constant-time checkers (e.g. dudect-style, ctgrind, binsec/rel) on the shipped artifact across compilers and flags.' },
	{ good: false, title: 'Trust the source comment', body: '“This function is constant-time” in C says nothing about the binary the optimizer actually emits.' },
	{ good: false, title: 'Test one compiler / one flag set', body: 'A different compiler or -O level can reintroduce the branch; constant-timeness is per-binary, not per-source.' },
	{ good: false, title: 'Assume PQC math implies PQC safety', body: 'Quantum computers already exist. Fault tolerance keeps errors in check during a calculation. Q-Day would require enough capacity and speed to break a deployed public-key system in practice. A hard lattice/code problem does not protect a leaky implementation, and side channels ignore the math.' },
];

export interface Preset {
	id: string;
	label: string;
	desc: string;
	cacheNoise: number;
	probes: number;
	optimized: boolean;
	noiseSpread: number; // how unevenly noise is spread across positions
}

export const PRESETS: Preset[] = [
	{ id: 'clean', label: 'Clean break', desc: 'Leaky toy mode with relatively quiet observations and more samples.', cacheNoise: 0.08, probes: 24, optimized: true, noiseSpread: 0.4 },
	{ id: 'noisy', label: 'Noisy co-tenant', desc: 'Synthetic observations with uneven reliability.', cacheNoise: 0.3, probes: 16, optimized: true, noiseSpread: 0.95 },
	{ id: 'few', label: 'Few probes', desc: 'Optimized but only a handful of Flush+Reload reads per position.', cacheNoise: 0.18, probes: 4, optimized: true, noiseSpread: 0.7 },
	{ id: 'fixed', label: 'Constant-time binary', desc: 'Silent toy channel. Every synthetic observation is a hit.', cacheNoise: 0.08, probes: 24, optimized: false, noiseSpread: 0.4 },
];
