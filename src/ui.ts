// ui.ts — HQC compiler-induced cache-timing attack lab.
import { runAttack, makeMessage, createRng, randomSeed, formatSeed, llr, beatsGuessing, channelDiscriminates } from './engine.ts';
import type { SimParams, AttackResult, PositionObs } from './engine.ts';
import { SOURCE_VIEW, COMPILED_VIEW, STEPS, TIMELINE, DEFENSES, PRESETS } from './data.ts';
import type { Preset, CodeView } from './data.ts';

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, html?: string): HTMLElementTagNameMap[K] {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (html !== undefined) node.innerHTML = html;
	return node;
}

function esc(s: string): string {
	return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

let announceTimer: number | null = null;
function announce(message: string): void {
	const live = document.getElementById('live-status');
	if (!live) return;
	if (announceTimer !== null) window.clearTimeout(announceTimer);
	live.textContent = '';
	announceTimer = window.setTimeout(() => {
		live.textContent = message;
		announceTimer = null;
	}, 50);
}

function renderHero(): HTMLElement {
	// A labeled <section> (region landmark), not a second <header>/banner — the
	// shared site bar is the page's only banner. The inner .cl-hero is a plain
	// div (not <header>) so it adds no second banner landmark.
	const hero = el('section', 'hero-panel');
	hero.setAttribute('aria-labelledby', 'hero-heading');
	hero.innerHTML = `
    <div class="cl-hero">
      <div class="cl-hero-main">
        <h1 id="hero-heading" class="cl-hero-title">HQC Cache-Timing Break</h1>
        <p class="cl-hero-sub">HQC · Compiler-Induced Flush+Reload · IACR 2026/693</p>
        <p class="cl-hero-desc">Compare majority and LLR-weighted repetition decoding on synthetic bits. The experiment was inspired by a compiler-introduced cache leak that Dong and Guo reported in an affected AVX2 build of HQC.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Compiler optimization can introduce secret-dependent behavior. The paper’s cache-timing full-decryption-style oracle involved a co-located observer and shared library pages. Verify constant-time behavior on the shipped binary.</p>
      </aside>
    </div>
    <aside class="challenge-callout" aria-label="Student challenge">
      <a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>
    </aside>
  `;
	return hero;
}

function codeCard(v: CodeView): string {
	return `
    <div class="panel-card">
      <div class="panel-header">
        <h3>${v.label}</h3>
        <span class="vs-chip ${v.tone === 'safe' ? 'vs-chip--stark' : 'vs-chip--snark'}">${v.tone === 'safe' ? 'no branch' : 'leaks'}</span>
      </div>
      <pre class="code-block" tabindex="0" role="region" aria-label="${v.label} source (scrollable)"><code>${esc(v.code)}</code></pre>
      <p class="panel-copy">${v.caption}</p>
    </div>`;
}

function renderDiff(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'same-source';
	section.setAttribute('aria-labelledby', 'diff-heading');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">The root cause</p>
        <h2 id="diff-heading">Same Source, Two Binaries</h2>
        <p class="section-footnote">
          The sketches illustrate how compilation can introduce a secret-dependent branch.
          The behavior depends on the implementation, compiler, optimization settings and target.
        </p>
      </div>
    </div>
    <div class="reuse-grid">
      ${codeCard(SOURCE_VIEW)}
      ${codeCard(COMPILED_VIEW)}
    </div>
  `;
	return section;
}

function renderLab(): HTMLElement {
	const section = el('section', 'lab-section');
	section.setAttribute('aria-labelledby', 'playground-heading');
	section.id = 'lab';
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Classroom simulation</p>
        <h2 id="playground-heading" tabindex="-1">Flush+Reload Oracle</h2>
        <p class="section-footnote">
          In this model, each repeated toy bit produces a noisy observation. Majority counts each
          vote equally, while the weighted vote gives more influence to a hit rate farther from 50%.
          The real cache observation provides a noisy clue about an internal Reed–Muller decoder value.
          The paper uses a separate Soft-ISD key-recovery analysis.
        </p>
      </div>
    </div>

    <div class="preset-row" role="group" aria-label="Preset scenarios">
      <span class="preset-label">Start here:</span>
      ${PRESETS.map(
				(p) => `
        <button type="button" class="preset-chip" data-preset="${p.id}" aria-label="${p.label}: ${p.desc}">
          <span class="preset-chip-title">${p.label}</span>
          <span class="preset-chip-desc">${p.desc}</span>
        </button>`,
			).join('')}
    </div>

    <ol class="how-steps" aria-label="How the attack works">
      ${STEPS.map(
				(s) => `
      <li class="how-step">
        <span class="how-step-num" aria-hidden="true">${s.num}</span>
        <div><h3>${s.title}</h3><p>${s.body}</p></div>
      </li>`,
			).join('')}
    </ol>

    <div class="cache-primer" role="note" aria-labelledby="cache-primer-title">
      <p class="cache-primer-title" id="cache-primer-title">Why a cache <em>hit</em> leaks a secret</p>
      <p class="cache-primer-body">
        Attacker and victim share the same library page in memory. The attacker
        <strong>flushes</strong> that line out of cache (<code class="mono-inline mono-inline--tiny">clflush</code>),
        lets the victim's branch run, then <strong>re-reads</strong> the line and times it. If the victim's
        branch touched the line, it is back in cache and the re-read is <strong>fast</strong> — a
        <span class="fs-tag fs-tag--hit">HIT</span>. If not, the re-read pulls from RAM and is
        <strong>slow</strong> — a <span class="fs-tag fs-tag--miss">miss</span>. So a hit means
        <em>someone else touched this line recently</em>, and that "someone" is the secret-dependent branch.
      </p>
      <div class="fs-strip" aria-hidden="true">
        <div class="fs-lane fs-lane--hit">
          <span class="fs-lane-label"><span class="fs-tag fs-tag--hit">HIT</span> branch touched the line</span>
          <span class="fs-track"><span class="fs-marker fs-marker--fast">fast</span></span>
          <span class="fs-scale">← ~50 cycles (L1/L2)</span>
        </div>
        <div class="fs-lane fs-lane--miss">
          <span class="fs-lane-label"><span class="fs-tag fs-tag--miss">miss</span> branch skipped it</span>
          <span class="fs-track"><span class="fs-marker fs-marker--slow">slow</span></span>
          <span class="fs-scale">~200+ cycles (RAM) →</span>
        </div>
      </div>
      <p class="cache-primer-note">The slider averages repeated synthetic observations. Real traces have hardware-dependent timing and resolution. <a href="https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/yarom">Cache observation background (Yarom and Falkner, 2014)</a>.</p>
    </div>

    <form class="control-bar" id="lab-controls" aria-label="Attack simulation controls" onsubmit="return false">
      <div class="control-group">
        <label for="bits">Secret message bits
          <span class="control-help">synthetic bits used to compare the votes</span>
        </label>
        <div class="slider-row">
          <input id="bits" name="bits" type="range" min="4" max="12" value="8" />
          <output id="bits-val" class="mono-inline" for="bits">8</output>
        </div>
      </div>

      <div class="control-group">
        <label for="repeats">Inner-code redundancy
          <span class="control-help">positions per bit (Reed–Muller stand-in)</span>
        </label>
        <div class="slider-row">
          <input id="repeats" name="repeats" type="range" min="1" max="7" value="5" />
          <output id="repeats-val" class="mono-inline" for="repeats">5</output>
        </div>
      </div>

      <div class="control-group">
        <label for="noise">Cache noise
          <span class="control-help">base probability for the synthetic noise model</span>
        </label>
        <div class="slider-row">
          <input id="noise" name="noise" type="range" min="0" max="40" value="12" step="1" />
          <output id="noise-val" class="mono-inline" for="noise">0.12</output>
        </div>
      </div>

      <div class="control-group">
        <label for="probes">Probes per position
          <span class="control-help">Flush+Reload reads averaged</span>
        </label>
        <div class="slider-row">
          <input id="probes" name="probes" type="range" min="1" max="32" value="16" step="1" />
          <output id="probes-val" class="mono-inline" for="probes">16</output>
        </div>
      </div>

      <div class="control-group">
        <label for="spread">Noise unevenness
          <span class="control-help">changes the mix of ambiguous and quieter positions</span>
        </label>
        <div class="slider-row">
          <input id="spread" name="spread" type="range" min="0" max="100" value="60" step="1" />
          <output id="spread-val" class="mono-inline" for="spread">0.60</output>
        </div>
      </div>

      <div class="control-group control-group--toggle">
        <label class="toggle-wrap" for="ct">
          <input id="ct" name="ct" type="checkbox" />
          <span class="toggle-text">
            <span class="toggle-title">Constant-time binary</span>
            <span class="control-help">show a secret-independent observation</span>
          </span>
        </label>
      </div>

      <div class="seed-row" role="group" aria-label="Run reproducibility">
        <span class="seed-label">Seed</span>
        <span id="seed-value" class="seed-value" aria-live="polite">—</span>
        <button id="seed-lock" type="button" class="seed-button" aria-pressed="false" aria-label="Lock seed so the same secret is reused on each run">
          <span class="seed-icon" aria-hidden="true">🔓</span>
          <span class="seed-button-text">Lock</span>
        </button>
        <button id="seed-copy" type="button" class="seed-button" aria-label="Copy seed to clipboard">
          <span class="seed-icon" aria-hidden="true">⧉</span>
          <span class="seed-button-text">Copy</span>
        </button>
      </div>

      <div class="control-group control-group--actions">
        <button id="reroll" class="ghost-button" type="button" aria-label="Generate a new random secret and re-run">
          <span aria-hidden="true">↻</span><span>New secret</span>
        </button>
        <button id="run" class="action-button" type="submit">
          <span aria-hidden="true">▶</span><span>Run Flush+Reload</span>
        </button>
      </div>
    </form>

    <div id="lab-results" class="lab-results lab-results--single" aria-live="off"></div>
  `;

	const $ = (id: string) => section.querySelector('#' + id) as HTMLElement;
	const bits = $('bits') as HTMLInputElement;
	const repeats = $('repeats') as HTMLInputElement;
	const noise = $('noise') as HTMLInputElement;
	const probes = $('probes') as HTMLInputElement;
	const spread = $('spread') as HTMLInputElement;
	const ct = $('ct') as HTMLInputElement;
	const runBtn = $('run') as HTMLButtonElement;
	const rerollBtn = $('reroll') as HTMLButtonElement;
	const seedLockBtn = $('seed-lock') as HTMLButtonElement;
	const seedCopyBtn = $('seed-copy') as HTMLButtonElement;
	const seedValue = $('seed-value');
	const labResults = $('lab-results');
	const form = $('lab-controls') as HTMLFormElement;

	const sync = () => {
		$('bits-val').textContent = bits.value;
		$('repeats-val').textContent = repeats.value;
		$('noise-val').textContent = (parseInt(noise.value, 10) / 100).toFixed(2);
		$('probes-val').textContent = probes.value;
		$('spread-val').textContent = (parseInt(spread.value, 10) / 100).toFixed(2);
	};
	const settingsChanged = () => {
		sync();
		for (const preset of section.querySelectorAll('.preset-chip.is-active')) {
			preset.classList.remove('is-active');
			preset.setAttribute('aria-pressed', 'false');
		}
		labResults.innerHTML = '<p class="section-footnote">Settings changed. Run the simulation to see a new result.</p>';
		announce('Settings changed. Run the simulation to see a new result.');
	};
	[bits, repeats, noise, probes, spread, ct].forEach((i) => i.addEventListener('input', settingsChanged));

	let currentSeed = randomSeed();
	let seedLocked = false;

	function refreshSeedChip(): void {
		seedValue.textContent = formatSeed(currentSeed);
		seedLockBtn.setAttribute('aria-pressed', seedLocked ? 'true' : 'false');
		seedLockBtn.classList.toggle('is-locked', seedLocked);
		const icon = seedLockBtn.querySelector('.seed-icon');
		const text = seedLockBtn.querySelector('.seed-button-text');
		if (icon) icon.textContent = seedLocked ? '🔒' : '🔓';
		if (text) text.textContent = seedLocked ? 'Locked' : 'Lock';
	}

	function chart(res: AttackResult, params: SimParams): string {
		const bars = res.observations
			.map((o, idx) => {
				const h = Math.max(2, o.hitRate * 100);
				const cls = o.hardBit === o.trueBit ? 'bar--hit' : 'bar--miss';
				const label = `Position ${o.position} (message bit ${o.messageBit}): secret bit ${o.trueBit}, hit-rate ${(o.hitRate * 100).toFixed(0)}%, read as ${o.hardBit}${o.hardBit === o.trueBit ? ', correct' : ', wrong'}`;
				return `<button type="button" class="bar ${cls}" style="--bar-height:${h}%" data-idx="${idx}" title="pos ${o.position}: secret ${o.trueBit}, ${(o.hitRate * 100).toFixed(0)}% ${o.hardBit === o.trueBit ? '✓' : '✗'}" aria-label="${label}"></button>`;
			})
			.join('');
		const footnote = params.optimized
			? 'Optimized binary model: a high hit rate favors toy bit 1 and a low rate favors 0. Noise can reverse the vote.'
			: 'Constant-time binary model: the simulator represents a secret-independent observation with 100% hits. That carries no information about the secret.';
		// [HIGH] Bridge: a compact copy of the compiled branch that lights up per
		// hovered/focused bar, tying one bar to one firing of the leaking select.
		return `
      <div class="timing-chart">
        <p class="chart-encoding" id="chart-encoding">
          <strong>Reading a bar.</strong> Height = probe hit-rate:
          <span class="enc-key enc-key--tall">tall favors toy bit 1</span>,
          <span class="enc-key enc-key--short">short favors toy bit 0</span>.
          Color = did noise flip the read:
          <span class="enc-key enc-key--hit">green = correct</span>,
          <span class="enc-key enc-key--miss">red = wrong</span>.
        </p>
        <div class="chart-scroll">
          <div class="chart-area" aria-describedby="chart-encoding">
            <div class="threshold-line" style="bottom:50%"><span>hit / miss</span></div>
            ${bars}
          </div>
        </div>
        <p class="section-footnote">${footnote}</p>
        <div class="bar-bridge" data-optimized="${params.optimized ? '1' : '0'}">
          <p class="bar-bridge-title">Trace a position in the toy channel</p>
          <pre class="bar-bridge-code" aria-hidden="true"><code><span class="bb-line" data-line="1">if (bit) out = a;   <span class="bb-note">// touches cache line for a</span></span>
<span class="bb-line" data-line="0">else     out = b;   <span class="bb-note">// touches cache line for b</span></span></code></pre>
          <p class="bar-bridge-say" id="bar-bridge-say" aria-live="polite">Hover or focus a bar to trace it back to the branch.</p>
        </div>
      </div>`;
	}

	function recovery(res: AttackResult, message: Uint8Array, params: SimParams): string {
		const soft = Array.from(res.recoveredSoft);
		const truth = Array.from(message);
		const cells = soft
			.map((b, i) => {
				const ok = b === truth[i];
				const cls = `bit ${b ? 'bit--set' : ''} ${ok ? '' : 'bit--wrong'}`.trim();
				return `<span class="${cls}" role="listitem" aria-label="Message bit ${i}: recovered ${b}${ok ? '' : ' (wrong)'}">${b}</span>`;
			})
			.join('');
		const truthCells = truth
			.map((b, i) => `<span class="bit ${b ? 'bit--set' : ''}" role="listitem" aria-label="Message bit ${i}: actual ${b}">${b}</span>`)
			.join('');
		const k = truth.length;
		const softPct = (res.accuracySoft * 100).toFixed(0);
		const hardPct = (res.accuracyHard * 100).toFixed(0);
		const softBeatsHard = res.bitsCorrectSoft > res.bitsCorrectHard;
		const edge = softBeatsHard
			? ` Reliability weighting recovered ${res.bitsCorrectSoft - res.bitsCorrectHard} more bit${res.bitsCorrectSoft - res.bitsCorrectHard === 1 ? '' : 's'} than a plain majority vote here.`
			: '';
		// The verdict is decided by the MEASURED recovery, not by the optimized
		// checkbox. Guessing k independent bits gets about k/2 right, so that is
		// the bar the defense has to hold recovery down to. If the defense is on
		// and recovery still beats chance, this says so instead of congratulating
		// it — the same discipline the sibling hqc-timing repo adopted.
		const chanceBits = k / 2;
		const beatsChance = beatsGuessing(res);
		const measured = `${res.bitsCorrectSoft}/${k} bits (${softPct}%)`;

		// A run whose probes all read the same is carrying no information, so the
		// tally beside it is the score of a constant all-ones guess against this
		// message — not recovery. Saying so is the difference between "83%" reading
		// as a leak and reading as what it is: the secret's Hamming weight.
		const silentChannel = !channelDiscriminates(res);
		const verdict = !params.optimized
			? beatsChance
				? `<strong>Defense FAILED.</strong> The constant-time path is selected, yet recovery reached ${measured} — above the ~${chanceBits} bits guessing alone would get, outside the noise band. A working constant-time decoder cannot produce this.` +
					edge
				: silentChannel
					? `Defense held in this model. Every simulated observation was identical, so the channel carried no information. A constant all-ones guess matched ${measured}.`
					: `Defense held — recovery is ${measured}, consistent with the ~${chanceBits} bits guessing alone would get.`
			: silentChannel
				? `Every position showed the same hit rate. A constant guess matched ${measured}.`
				: res.accuracySoft === 1
					? `All toy bits matched (${measured}).` + edge
				: res.accuracySoft > 0.8
					? `Most toy bits matched (${measured}). Try changing the simulation settings.` + edge
					: beatsChance
						? `${measured} exceeds this toy check’s cutoff for a random guess (mean ${chanceBits} matches).` +
							edge
						: `${measured} stays within this toy check’s cutoff for a random guess (mean ${chanceBits} matches).` +
							edge;
		return `
      <ul class="confusion-row" aria-label="Recovery comparison">
        <li class="confusion-cell confusion-cell--tp"><span class="confusion-val">${res.bitsCorrectSoft}/${k}</span><span class="confusion-label">Weighted repetition</span></li>
        <li class="confusion-cell confusion-cell--fn"><span class="confusion-val">${res.bitsCorrectHard}/${k}</span><span class="confusion-label">hard-decision</span></li>
        <li class="confusion-cell confusion-cell--fp"><span class="confusion-val">${res.totalProbes.toLocaleString()}</span><span class="confusion-label">probes</span></li>
      </ul>
      <details class="bit-details">
        <summary>Show bit-by-bit recovery</summary>
        <p class="hero-metric-label hero-metric-label--spaced">Recovered (weighted repetition)</p>
        <div class="bit-row" role="list" aria-label="Recovered message bits">${cells}</div>
        <p class="hero-metric-label hero-metric-label--spaced">Actual message</p>
        <div class="bit-row" role="list" aria-label="Actual message bits">${truthCells}</div>
      </details>
      <p class="recovery-stat"><strong>${softPct}%</strong> weighted repetition · ${hardPct}% hard-decision</p>
      <p class="panel-copy">${verdict}</p>
    `;
	}

	// Weighted-repetition explainer. For ONE message bit, expose the per-position
	// evidence the decoder actually uses: observed hit-rate, the scaled
	// distance 2|p-0.5|, and the signed LLR vote log(p/(1-p)). Then contrast the two
	// tallies the engine computes — a plain head-count (majority) vs the summed
	// log odds — so the learner can SEE why weighting wins, not take it on
	// faith. Everything here is derived from the same observations runAttack
	// produced; nothing is fabricated.
	function pickInstructiveBit(res: AttackResult, message: Uint8Array): number {
		const k = message.length;
		if (k === 0) return 0;
		// Prefer a bit where the weighted vote is right AND hard-decision is wrong: the
		// headline "reliability weighting rescues a bit majority loses" case.
		for (let i = 0; i < k; i++) {
			if (res.recoveredSoft[i] === message[i] && res.recoveredHard[i] !== message[i]) return i;
		}
		// Otherwise the bit whose positions have the widest reliability spread —
		// where the mechanism is most visible even if both decoders agree.
		let best = 0;
		let bestSpread = -1;
		for (let i = 0; i < k; i++) {
			const g = res.observations.filter((o) => o.messageBit === i);
			if (!g.length) continue;
			const rels = g.map((o) => o.reliability);
			const spread = Math.max(...rels) - Math.min(...rels);
			if (spread > bestSpread) {
				bestSpread = spread;
				best = i;
			}
		}
		return best;
	}

	function softVote(res: AttackResult, message: Uint8Array, params: SimParams): string {
		const k = message.length;
		if (k === 0 || !params.optimized) return '';
		const bitIdx = pickInstructiveBit(res, message);
		const group: PositionObs[] = res.observations.filter((o) => o.messageBit === bitIdx);
		if (!group.length) return '';

		const trueBit = message[bitIdx] ?? 0;
		const maxAbsLlr = Math.max(1e-6, ...group.map((o) => Math.abs(llr(o.hitRate))));
		const ones = group.reduce((a, o) => a + o.hardBit, 0);
		const zeros = group.length - ones;
		const majorityBit = ones * 2 > group.length ? 1 : 0;
		const llrSum = group.reduce((a, o) => a + llr(o.hitRate), 0);
		const softBit = llrSum > 0 ? 1 : 0;

		const rows = group
			.map((o) => {
				const l = llr(o.hitRate);
				const votesOne = l > 0;
				const rel = Math.min(1, o.reliability); // |p-0.5|*2 in 0..1
				const relPct = (rel * 100).toFixed(0);
				const llrPct = (Math.min(1, Math.abs(l) / maxAbsLlr) * 100).toFixed(0);
				const hardOne = o.hardBit === 1;
				return `
        <tr>
          <td class="sv-hit">${(o.hitRate * 100).toFixed(0)}%</td>
          <td>
            <span class="sv-chip ${hardOne ? 'sv-chip--one' : 'sv-chip--zero'}">reads ${o.hardBit}</span>
          </td>
          <td class="sv-barcell">
            <span class="sv-weight"><span class="sv-weight-fill" style="width:${relPct}%"></span></span>
            <span class="sv-num">${rel.toFixed(2)}</span>
          </td>
          <td class="sv-barcell">
            <span class="sv-llr sv-llr--${votesOne ? 'one' : 'zero'}"><span class="sv-llr-fill" style="width:${llrPct}%"></span></span>
            <span class="sv-num">${l >= 0 ? '+' : '−'}${Math.abs(l).toFixed(2)}</span>
          </td>
        </tr>`;
			})
			.join('');

		const majorityOk = majorityBit === trueBit;
		const softOk = softBit === trueBit;
		const rescued = softOk && !majorityOk;
		const note = rescued
			? `Here a cluster of low-reliability positions <strong>won the head-count</strong> (majority read ${majorityBit}) but their votes carry almost no weight, so the summed LLR still lands on the true bit ${trueBit}. In this example, the more certain vote outweighs several weaker ones.`
			: majorityBit === softBit
				? `On this bit both tallies agree (${softBit}). Raise <em>Noise unevenness</em> and re-run: as reliabilities spread out, look for a bit where the head-count and the weighted sum split.`
				: `The head-count and weighted sum disagree on this bit — reliability weighting overrides the raw vote count.`;

		return `
      <details class="soft-vote">
        <summary>Compare the votes for one toy bit</summary>
        <p class="soft-vote-intro">
          Message bit <strong>${bitIdx}</strong> is carried by ${group.length} codeword positions.
          Each position reads a noisy 0 or 1. <strong>Majority vote</strong> counts those reads at full weight.
          <strong>Weighted repetition</strong> sums the signed log odds <span class="mono-inline mono-inline--tiny">log(p/(1−p))</span>, where <em>p</em> is the hit rate clipped to [0.001, 0.999]. The distance column scales the observed rate’s distance from 50% to the range 0–1.
        </p>
        <div class="soft-vote-scroll" tabindex="0" role="region" aria-label="Per-position votes for the traced message bit (scrollable)">
          <table class="soft-vote-table">
            <caption class="sr-only">Per-position hit-rate, hard read, scaled distance from 50%, and signed log-odds vote for message bit ${bitIdx}</caption>
            <thead>
              <tr>
                <th scope="col">Hit-rate</th>
                <th scope="col">Hard read</th>
                <th scope="col">Distance 2|p−0.5|</th>
                <th scope="col">LLR vote</th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
        <ul class="tally-row" aria-label="Tally comparison">
          <li class="tally-cell ${majorityOk ? 'tally-cell--ok' : 'tally-cell--bad'}">
            <span class="tally-label">Majority (head-count)</span>
            <span class="tally-val">${ones}×&hairsp;1 vs ${zeros}×&hairsp;0 → <strong>${majorityBit}</strong></span>
            <span class="tally-flag">${majorityOk ? '✓ matches secret' : '✗ wrong'}</span>
          </li>
          <li class="tally-cell ${softOk ? 'tally-cell--ok' : 'tally-cell--bad'}">
            <span class="tally-label">Weighted vote (Σ LLR)</span>
            <span class="tally-val">Σ = ${llrSum >= 0 ? '+' : '−'}${Math.abs(llrSum).toFixed(2)} → <strong>${softBit}</strong></span>
            <span class="tally-flag">${softOk ? '✓ matches secret' : '✗ wrong'}</span>
          </li>
        </ul>
        <p class="soft-vote-note">${note}</p>
      </details>`;
	}

	function chipFor(res: AttackResult, params: SimParams): { cls: string; text: string } {
		// Like the verdict line, this reports what the run measured. "Defended"
		// has to be earned by recovery staying at the guessing baseline, not
		// assumed from the constant-time checkbox.
		const beatsChance = beatsGuessing(res);
		if (!params.optimized) {
			return beatsChance
				? { cls: 'vs-chip vs-chip--tie', text: 'Defense failed' }
				: { cls: 'vs-chip vs-chip--stark', text: 'Defended' };
		}
		if (!channelDiscriminates(res)) return { cls: 'vs-chip vs-chip--stark', text: 'No variation' };
		if (res.accuracySoft === 1) return { cls: 'vs-chip vs-chip--snark', text: 'All toy bits matched' };
		return beatsChance
			? { cls: 'vs-chip vs-chip--tie', text: 'Partial' }
			: { cls: 'vs-chip vs-chip--stark', text: 'No signal' };
	}

	// [HIGH] Attach hover/focus behavior to each bar so it lights up the matching
	// branch line in the mini compiled panel and narrates the causal chain for
	// that one position: secret bit -> which line the branch touches -> hit/miss.
	function wireBarBridge(res: AttackResult, params: SimParams): void {
		const bridge = labResults.querySelector('.bar-bridge');
		const say = labResults.querySelector('#bar-bridge-say');
		const bars = labResults.querySelectorAll<HTMLButtonElement>('.bar');
		if (!bridge || !say) return;
		const codeLines = bridge.querySelectorAll<HTMLElement>('.bb-line');
		const clear = () => {
			bridge.classList.remove('is-active');
			codeLines.forEach((c) => c.classList.remove('bb-line--hot'));
			say.textContent = params.optimized
				? 'Hover or focus a bar to trace it back to the branch.'
				: 'Constant-time binary model: each observation is identical, independently of the toy bit.';
		};
		const activate = (idx: number) => {
			const o = res.observations[idx];
			if (!o) return;
			bridge.classList.add('is-active');
			const line = o.trueBit === 1 ? 1 : 0;
			codeLines.forEach((c) => c.classList.toggle('bb-line--hot', c.dataset['line'] === String(line)));
			const touched = o.trueBit === 1 ? 'a' : 'b';
			const outcome = o.hardBit === o.trueBit ? 'read correctly' : 'flipped by noise';
			say.innerHTML = params.optimized
				? `Position ${o.position}: <strong>secret bit = ${o.trueBit}</strong> → branch touches line <strong>${touched}</strong> → probe ${o.trueBit === 1 ? '<span class="bb-hit">HIT</span>' : '<span class="bb-miss">miss</span>'} (${(o.hitRate * 100).toFixed(0)}% over ${params.probes} reads, ${outcome}).`
				: `Position ${o.position}: this observation shows a hit regardless of the toy bit because the model uses identical observations.`;
		};
		bars.forEach((bar) => {
			const idx = parseInt(bar.dataset['idx'] ?? '-1', 10);
			bar.addEventListener('mouseenter', () => activate(idx));
			bar.addEventListener('focus', () => activate(idx));
			bar.addEventListener('mouseleave', clear);
			bar.addEventListener('blur', clear);
		});
		clear();
	}

	function render(message: Uint8Array, res: AttackResult, params: SimParams): void {
		const chip = chipFor(res, params);
		labResults.innerHTML = `
      <div class="result-column">
        <div class="panel-card panel-card--wide">
          <div class="panel-header">
            <h3>Per-position cache hit-rate</h3>
            <span class="${chip.cls}" role="status">${chip.text}</span>
          </div>
          <ul class="chart-legend" aria-label="Chart legend">
            <li><span class="legend-swatch legend-swatch--hit" aria-hidden="true"></span>Read correctly</li>
            <li><span class="legend-swatch legend-swatch--miss" aria-hidden="true"></span>Misread</li>
            <li><span class="legend-swatch legend-swatch--thr" aria-hidden="true"></span>50% hit/miss line</li>
          </ul>
          ${chart(res, params)}
        </div>
        <div class="panel-card">
          <h3>Recovery</h3>
          <div class="recovery-out">${recovery(res, message, params)}</div>
          ${softVote(res, message, params)}
        </div>
      </div>`;
		wireBarBridge(res, params);
		announce(
			params.optimized
				? !channelDiscriminates(res)
					? `Every position showed the same hit rate. A constant guess matched ${res.bitsCorrectSoft} of ${message.length} toy bits.`
					: `Simulation complete. Weighted repetition matched ${res.bitsCorrectSoft} of ${message.length} toy bits, ${(res.accuracySoft * 100).toFixed(0)}%.`
				: `Constant-time model: channel silent. A constant guess matched ${res.bitsCorrectSoft} of ${message.length} toy bits.`,
		);
	}

	function run(): void {
		if (!seedLocked) currentSeed = randomSeed();
		refreshSeedChip();
		runBtn.disabled = true;
		runBtn.classList.add('is-running');
		runBtn.setAttribute('aria-busy', 'true');
		announce('Running Flush+Reload…');
		window.setTimeout(() => {
			try {
				const k = parseInt(bits.value, 10);
				const secret = makeMessage(k, createRng(currentSeed));
				const params: SimParams = {
					messageBits: k,
					repeats: parseInt(repeats.value, 10),
					cacheNoise: parseInt(noise.value, 10) / 100,
					probes: parseInt(probes.value, 10),
					noiseSpread: parseInt(spread.value, 10) / 100,
					optimized: !ct.checked,
					rng: createRng((currentSeed ^ 0xa5a5a5a5) >>> 0),
				};
				const res = runAttack(secret, params);
				render(secret, res, params);
			} finally {
				runBtn.disabled = false;
				runBtn.classList.remove('is-running');
				runBtn.removeAttribute('aria-busy');
			}
		}, 0);
	}

	form.addEventListener('submit', (e) => {
		e.preventDefault();
		run();
	});
	runBtn.addEventListener('click', (e) => {
		e.preventDefault();
		run();
	});
	rerollBtn.addEventListener('click', (e) => {
		e.preventDefault();
		currentSeed = randomSeed();
		const wasLocked = seedLocked;
		seedLocked = false;
		run();
		seedLocked = wasLocked;
		refreshSeedChip();
	});
	seedLockBtn.addEventListener('click', () => {
		seedLocked = !seedLocked;
		refreshSeedChip();
	});
	seedCopyBtn.addEventListener('click', async () => {
		try {
			await navigator.clipboard.writeText(formatSeed(currentSeed));
			const t = seedCopyBtn.querySelector('.seed-button-text');
			if (t) {
				const prev = t.textContent;
				t.textContent = 'Copied';
				window.setTimeout(() => {
					t.textContent = prev;
				}, 1200);
			}
		} catch (e) {
			// clipboard unavailable; non-fatal
		}
	});

	function applyPreset(p: Preset): void {
		noise.value = String(Math.round(p.cacheNoise * 100));
		probes.value = String(p.probes);
		spread.value = String(Math.round(p.noiseSpread * 100));
		ct.checked = !p.optimized;
		sync();
		section.querySelectorAll<HTMLButtonElement>('.preset-chip').forEach((b) => {
			const isActive = b.dataset['preset'] === p.id;
			b.classList.toggle('is-active', isActive);
			b.setAttribute('aria-pressed', isActive ? 'true' : 'false');
		});
		run();
	}
	section.querySelectorAll<HTMLButtonElement>('.preset-chip').forEach((btn) => {
		btn.addEventListener('click', () => {
			const preset = PRESETS.find((p) => p.id === btn.dataset['preset']);
			if (preset) applyPreset(preset);
		});
	});

	refreshSeedChip();
	queueMicrotask(() => applyPreset(PRESETS[0]!));
	return section;
}

function renderTimeline(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'history';
	section.setAttribute('aria-labelledby', 'timeline-heading');
	const items = TIMELINE.map((t) => {
		const cite = t.source
			? `<p class="attack-source"><a href="${t.source.url}" rel="noopener" target="_blank">${t.source.label} <span aria-hidden="true">↗</span></a></p>`
			: '';
		return `
    <article class="attack-step">
      <div class="attack-year" aria-hidden="true">${t.year}</div>
      <div class="attack-body">
        <div class="panel-header">
          <h3><span class="sr-only">${t.year}: </span>${t.title}</h3>
          <span class="vs-chip vs-chip--tie">${t.leak}</span>
        </div>
        <p class="panel-copy">${t.body}</p>
        ${cite}
      </div>
    </article>`;
	}).join('');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Real history</p>
        <h2 id="timeline-heading">How HQC Got Here</h2>
        <p class="section-footnote">Four documented timing and cache side channels in HQC. Dong and Guo’s 2026 report describes a cache-timing full-decryption-style oracle in the affected HQC build. The browser exercise uses synthetic observations.</p>
      </div>
    </div>
    <div class="attack-flow">${items}</div>
  `;
	return section;
}

function renderDefenses(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'defenses';
	section.setAttribute('aria-labelledby', 'defenses-heading');
	const good = DEFENSES.filter((d) => d.good).map((d) => `<li><strong>${d.title}.</strong> ${d.body}</li>`).join('');
	const bad = DEFENSES.filter((d) => !d.good).map((d) => `<li><strong>${d.title}.</strong> ${d.body}</li>`).join('');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Mitigation</p>
        <h2 id="defenses-heading">Keeping the Binary Honest</h2>
        <p class="section-footnote">
          Check the binaries you ship for each supported compiler version, target architecture and
          optimization configuration. In the <a href="https://opencryptology.org/2026/2653">CTGREP study</a>,
          Liu and colleagues analyzed seven cryptographic libraries across three Clang versions,
          six target platforms and thousands of compiler configurations.
        </p>
      </div>
    </div>
    <div class="reuse-grid">
      <div class="panel-card">
        <h3 id="defenses-do"><span class="sr-only">Recommended: </span>Do</h3>
        <ul class="trait-list trait-list--good" aria-labelledby="defenses-do">${good}</ul>
      </div>
      <div class="panel-card">
        <h3 id="defenses-dont"><span class="sr-only">Avoid: </span>Don’t</h3>
        <ul class="trait-list trait-list--bad" aria-labelledby="defenses-dont">${bad}</ul>
      </div>
    </div>
    <div class="warning-banner" role="note">
      <span class="warning-icon" aria-hidden="true">⚠️</span>
      <span>The classroom exercise uses synthetic data and repeated bits. Dong &amp; Guo studied an actual Reed–Muller implementation and used Soft-ISD for their separate key-recovery analysis.</span>
    </div>
    <p class="section-footnote">
      The noise controls vary a synthetic distribution. The simulator represents a secret-independent
      channel with identical observations and uses repetition votes on toy bits. It omits the real
      decoder and the timing constraints of collecting measurements. Cache hierarchy, scheduling and
      other hardware effects can change actual observations. The model’s rates are classroom results.
    </p>
  `;
	return section;
}

/** The exhibits in page order, for the strip under the hero. The Challenge is last. */
const EXHIBITS: readonly { id: string; title: string }[] = [
	{ id: 'same-source', title: 'Same Source, Two Binaries' },
	{ id: 'lab', title: 'Flush+Reload Oracle' },
	{ id: 'history', title: 'How HQC Got Here' },
	{ id: 'defenses', title: 'Keeping the Binary Honest' },
	{ id: 'challenge', title: 'Challenge' },
];

function renderStrip(): HTMLElement {
	const nav = el('nav', 'exhibit-strip');
	nav.setAttribute('aria-label', 'Exhibits');
	nav.innerHTML = `
    <ol role="list">
      ${EXHIBITS.map(
				(x, i) => `
      <li><a class="exhibit-strip-item" href="#${x.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${x.title}</a></li>`,
			).join('')}
    </ol>
  `;
	return nav;
}

/**
 * Underline the strip cell of the exhibit being read: the last exhibit whose top has
 * scrolled above a line near the top of the window, or the first exhibit before that.
 */
function followStrip(nav: HTMLElement): void {
	const links = Array.from(nav.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item'));
	const targets = EXHIBITS.map((x) => document.getElementById(x.id));
	let queued = false;
	const update = (): void => {
		queued = false;
		const line = Math.max(100, window.innerHeight * 0.3);
		let current = 0;
		targets.forEach((target, i) => {
			if (target && target.getBoundingClientRect().top <= line) current = i;
		});
		links.forEach((link, i) => {
			if (i === current) link.setAttribute('aria-current', 'true');
			else link.removeAttribute('aria-current');
		});
	};
	const queue = (): void => {
		if (queued) return;
		queued = true;
		window.requestAnimationFrame(update);
	};
	window.addEventListener('scroll', queue, { passive: true });
	window.addEventListener('resize', queue);
	update();
}

export function mountApp(root: HTMLDivElement): void {
	const shell = el('div', 'page-shell');
	// index.html has no <main>, so the lab content gets one here. Further reading,
	// Related demos and the footer follow it in index.html, in the same column.
	const main = el('main', 'page-main');
	main.id = 'main-content';
	// The student Challenge stands after every exhibit, last in <main>. It is drawn
	// once here and never again, so a student's program survives everything the lab does.
	const challenge = el('section', 'challenge-shell');
	challenge.id = 'challenge';
	challenge.setAttribute('aria-label', 'Challenge');
	const strip = renderStrip();
	main.append(renderHero(), strip, renderDiff(), renderLab(), renderTimeline(), renderDefenses(), challenge);
	shell.append(main);
	root.appendChild(shell);
	followStrip(strip);
}
