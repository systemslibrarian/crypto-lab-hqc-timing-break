import './style.css';
import './extra.css';
import { runAttack, makeMessage, createRng } from './engine.ts';
import { mountApp } from './ui.ts';
import { mountHqcTimingChallenge } from './student-challenge.ts';

// Self-test: optimized binary leaks (weighted repetition recovers); constant-time binary does not.
console.group('crypto-lab-hqc-timing-break: cache-channel self-test');
const msg = makeMessage(8, createRng(0x1234));
const leak = runAttack(msg, { messageBits: 8, repeats: 5, cacheNoise: 0.12, probes: 16, optimized: true, rng: createRng(0x9999) });
const fixed = runAttack(msg, { messageBits: 8, repeats: 5, cacheNoise: 0.12, probes: 16, optimized: false, rng: createRng(0x9999) });
console.log('Optimized binary     -> weighted repetition:', (leak.accuracySoft * 100).toFixed(0) + '%', 'hard:', (leak.accuracyHard * 100).toFixed(0) + '%');
console.log('Constant-time binary -> weighted repetition:', (fixed.accuracySoft * 100).toFixed(0) + '%', '(no usable signal)');
console.log('Total Flush+Reload probes:', leak.totalProbes.toLocaleString());
console.groupEnd();

mountApp(document.querySelector<HTMLDivElement>('#app')!);

/**
 * Call `then` once the Flush+Reload exhibit has drawn its first result. That result appears
 * a moment after the page loads and makes the page longer, so a link to #challenge or
 * #share= is followed only after it, and lands on the panel.
 */
function afterFirstResult(then: () => void): void {
	const drawn = (): boolean => document.querySelector('#lab-results .timing-chart') !== null;
	if (drawn()) {
		then();
		return;
	}
	let done = false;
	const finish = (): void => {
		if (done) return;
		done = true;
		observer.disconnect();
		window.clearTimeout(fallback);
		then();
	};
	const observer = new MutationObserver(() => {
		if (drawn()) finish();
	});
	observer.observe(document.querySelector('#lab-results') ?? document.body, { childList: true, subtree: true });
	const fallback = window.setTimeout(finish, 3000);
}

const challenge = document.getElementById('challenge');
if (challenge) {
	afterFirstResult(() => {
		mountHqcTimingChallenge(challenge);
		// A link to the Challenge or to another exhibit of the strip lands on it now that the page above has its length.
		const exhibit = Array.from(document.querySelectorAll('.exhibit-strip a')).some((link) => link.getAttribute('href') === window.location.hash);
		if (exhibit) document.getElementById(window.location.hash.slice(1))?.scrollIntoView({ block: 'start' });

		// Earlier Challenge links in the Crypto Lab catalog used these two names.
		const openOldLinks = (): void => {
			if (window.location.hash !== '#student-adversary' && window.location.hash !== '#attack-challenge') return;
			window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}#challenge`);
			challenge.scrollIntoView({ block: 'start' });
		};
		openOldLinks();
		window.addEventListener('hashchange', openOldLinks);
	});
}

(function initThemeToggle() {
	const button = document.getElementById('theme-toggle') as HTMLButtonElement | null;
	if (!button) return;
	function reflect(theme: string): void {
		document.documentElement.setAttribute('data-theme', theme);
		const isDark = theme === 'dark';
		const icon = button!.querySelector('span');
		const glyph = isDark ? '\u{1F319}' : '☀️';
		if (icon) icon.textContent = glyph;
		else button!.textContent = glyph;
		button!.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
		button!.setAttribute('aria-pressed', isDark ? 'true' : 'false');
	}
	function persist(theme: string): void {
		try {
			localStorage.setItem('theme', theme);
		} catch (e) {
			// localStorage may be blocked; non-fatal.
		}
	}
	function hasExplicitChoice(): boolean {
		try {
			return localStorage.getItem('theme') !== null;
		} catch (e) {
			return false;
		}
	}
	reflect(document.documentElement.getAttribute('data-theme') ?? 'dark');
	button.addEventListener('click', () => {
		const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
		reflect(next);
		persist(next);
	});
	const mql = window.matchMedia?.('(prefers-color-scheme: dark)');
	mql?.addEventListener?.('change', (e) => {
		if (hasExplicitChoice()) return;
		reflect(e.matches ? 'dark' : 'light');
	});
})();
