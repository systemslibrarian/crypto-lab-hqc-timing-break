import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'hqc-timing-break-python-kit.zip',
  reading: '#further-reading',
  readingItems: 1,
  define: 'def recover(oracle) -> list[int]:',
  /** Programs that break a rule of the game, and words the error must contain. The unit tests hold the other rules. */
  misuse: [
    { body: 'return "0101"', says: /must return a list of 32 numbers, each 0 or 1/ },
    { body: 'return [0] * 31', says: /must return exactly 32 numbers, but your list has 31/ },
    { body: 'return [True] * 32', says: /The item at position 0 of your list is True or False/ },
    { body: 'return oracle.probe_optimized(0)', says: /with one whole number of rounds from 1 to 15/ },
    { body: 'return [oracle.probe_constant_time(10), oracle.probe_optimized(6)]', says: /Over budget: this game allows 15 rounds in total, on both binaries together/ },
    { body: 'return [oracle.info() for _ in range(9)]', says: /at most 8 calls/ },
  ],
};

const SOLUTION = program('solutions/weighted_vote.py');
const WEIGHTED = 'score = sum(weight(hits, rounds) for hits in mine)';
const READ = 'counts = oracle.probe_optimized(rounds)';

/**
 * The control is the finished attack on the constant-time binary. Every count is 15 there, so it answers 1
 * for all 32 bits, which is right for one secret in 2^32. The starter answers 0 for all 32 bits, with the same
 * chance. The solution loses about 1 game in 45,000 (a bit with no quiet position, or one that the busy lines
 * outweigh), so ten games in a row are won in 99.98% of the runs.
 */
const EXERCISES = [
  {
    id: 'hqc-weighted-vote',
    starter: program('starters/weighted_vote.py'),
    solution: SOLUTION,
    control: SOLUTION.replace(READ, 'counts = oracle.probe_constant_time(rounds)'),
    controlSays: 'All your probes came from the constant-time binary',
  },
];

test('the control program is the solution on the constant-time binary', async ({ page }) => {
  const { solution, control } = EXERCISES[0]!;
  expect(control).not.toBe(solution);
  expect(control).toContain('counts = oracle.probe_constant_time(rounds)');

  // One button loads the same control from the page. It is the solution with two changed lines: the comment
  // and the probe. If the solution changes and a replacement finds nothing, this list is no longer complete.
  await page.goto('./#challenge');
  await page.locator('#student-worked summary').click();
  await page.getByRole('button', { name: 'Load the constant-time version' }).click();
  const loaded = (await page.locator('#student-code').inputValue()).split('\n');
  const original = solution.split('\n');
  expect(loaded).toHaveLength(original.length);
  expect(loaded.filter((line, index) => line !== original[index]).map((line) => line.trim())).toEqual([
    '# The only change: read the constant-time binary, where every read is a hit.',
    'counts = oracle.probe_constant_time(rounds)',
  ]);
  await expect(page.locator('#student-extension-code')).toHaveText(loaded.join('\n'));
});

test('the quick reference names the return type of this lab', async ({ page }) => {
  await page.goto('./#challenge');
  await page.locator('#student-python-reference summary').click();
  const reference = page.locator('#student-python-reference ul');
  await expect(reference).toContainText('recover(oracle) returns a list of 32 numbers, each 0 or 1');
  await expect(reference).not.toContainText('serialized bytes');
  await expect(reference).not.toContainText('byte format on the card');
});

test('a majority vote on the same counts loses some of 20 games', async ({ page }) => {
  test.setTimeout(240_000);
  // Theory: the majority vote wins 65.4% of the games with all 15 rounds. 20 wins in 20 games happen in
  // 2 runs out of 10,000, and fewer than 4 wins in about 5 runs out of a million.
  const majority = SOLUTION.replace(WEIGHTED, 'score = sum(1 if 2 * hits > rounds else -1 for hits in mine)');
  expect(majority).not.toBe(SOLUTION);
  await page.goto('./#challenge');
  const won = await wins(page, majority, 20);
  expect(won).toBeGreaterThanOrEqual(4);
  expect(won).toBeLessThan(20);
  await expect(page.locator('#student-trial')).toContainText('bits');
});

test('links to the panel land on it after the exhibit has drawn its first result', async ({ page }) => {
  await page.goto('./#challenge');
  await expect(page.locator('#lab-results .timing-chart')).toBeVisible();
  await expect(page.locator('#challenge h2').first()).toBeInViewport();
  await page.locator('#student-code').fill(EXERCISES[0]!.control);
  await page.locator('#student-share').click();
  const link = await page.locator('#student-share-link').evaluate((node) => (node as HTMLInputElement).value || node.textContent || '');
  expect(link).toContain('#share=');
  await page.goto('about:blank');
  await page.goto(link);
  await expect(page.locator('#student-code')).toHaveValue(EXERCISES[0]!.control);
  await expect(page.locator('#challenge h2').first()).toBeInViewport();
});

test('using the exhibit keeps the student\'s program, and the footer stays after the panel', async ({ page }) => {
  await page.goto('./#challenge');
  await page.locator('#student-code').fill(SOLUTION);
  await page.locator('.preset-chip[data-preset="noisy"]').click();
  await expect(page.locator('.preset-chip[data-preset="noisy"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#lab-results .timing-chart')).toBeVisible();
  await expect(page.locator('#student-code')).toHaveValue(SOLUTION);
  await expect(page.locator('footer')).toHaveCount(1);
  // The shared layout: the panel ends <main>, then Further reading, Related demos and the footer with the verse.
  await expect(page.locator('main > #challenge:last-child')).toHaveCount(1);
  await expect(page.locator('#further-reading + .related-demos + footer')).toContainText('1 Corinthians 10:31');
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
