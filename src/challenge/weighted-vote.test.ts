import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixtureText from '../../python/fixtures/weighted-vote.json?raw';

import { drawFlipProb, llr, type Rng } from '../engine.ts';
import {
  CACHE_NOISE,
  INFO_LIMIT,
  NOISE_UNEVENNESS,
  POSITIONS,
  POSITIONS_PER_BIT,
  ROUND_BUDGET,
  SECRET_BITS,
  bitOfPosition,
  createWeightedVoteChallenge,
  dealChannel,
  evaluateRecovery,
  explainRecovery,
  probePositions,
  publicInfo,
  readAnswer,
  type Binary,
  type Channel,
} from './weighted-vote.ts';

/** Values computed by a separate script from the written channel model, not by the lab or the kit. */
const fixture = JSON.parse(fixtureText) as {
  bits: number;
  positions_per_bit: number;
  positions: number;
  round_budget: number;
  cache_noise: number;
  noise_unevenness: number;
  flip_cases: { draws: number[]; flip: number }[];
  probe_cases: { bit: number; flip: number; binary: Binary; draws: number[]; hits: number }[];
  log_odds_15: number[];
  example_bit: { true_bit: number; counts: number[]; majority_ones: number; majority_bit: number; weighted_sum: number; weighted_bit: number };
  predictions: { majority_game_success_15: number; weighted_game_success_15_at_least: number };
};

/** A generator that returns the listed numbers and then refuses, so a test sees every draw it causes. */
function scripted(draws: readonly number[]): Rng {
  let next = 0;
  return () => {
    if (next >= draws.length) throw new Error('the scripted draws ran out');
    next += 1;
    return draws[next - 1]!;
  };
}

/** The lab's weighted vote: the sum of the clipped log odds of the 45 hit rates of each bit. */
function weightedVote(counts: readonly number[], rounds: number): number[] {
  return Array.from({ length: SECRET_BITS }, (_, bit) => {
    let score = 0;
    for (let copy = 0; copy < POSITIONS_PER_BIT; copy += 1) score += llr(counts[bit * POSITIONS_PER_BIT + copy]! / rounds);
    return score > 0 ? 1 : 0;
  });
}

/** The lab's majority vote: each position reads 1 when more than half its reads were hits. */
function majorityVote(counts: readonly number[], rounds: number): number[] {
  return Array.from({ length: SECRET_BITS }, (_, bit) => {
    let ones = 0;
    for (let copy = 0; copy < POSITIONS_PER_BIT; copy += 1) if (counts[bit * POSITIONS_PER_BIT + copy]! / rounds > 0.5) ones += 1;
    return ones * 2 > POSITIONS_PER_BIT ? 1 : 0;
  });
}

const probe = async (game: StudentGame<number[]>, binary: Binary, rounds: number): Promise<number[]> =>
  await game.oracles[`probe_${binary}`]!(rounds) as number[];

/** A channel in which every line is quiet, so each count is exactly rounds times the bit. */
const quietChannel = (secret: readonly number[]): Channel => ({ secret, flips: new Array<number>(POSITIONS).fill(0) });
const pattern: number[] = Array.from({ length: SECRET_BITS }, (_, bit) => (bit % 3 === 0 ? 1 : 0));

describe('HQC weighted-vote Challenge', () => {
  it('pins the sizes, the round budget, the lab settings and what info() discloses', async () => {
    expect([SECRET_BITS, POSITIONS_PER_BIT, POSITIONS, ROUND_BUDGET, INFO_LIMIT]).toEqual([fixture.bits, fixture.positions_per_bit, fixture.positions, fixture.round_budget, 8]);
    expect([CACHE_NOISE, NOISE_UNEVENNESS]).toEqual([fixture.cache_noise, fixture.noise_unevenness]);
    const expected = {
      bits: 32, positions_per_bit: 45, positions: 1440, round_budget: 15, cache_noise: 0.3, noise_unevenness: 0.75,
    };
    expect(publicInfo()).toEqual(expected);
    const game = createWeightedVoteChallenge();
    expect(await game.oracles.info!([])).toEqual(expected);
    expect(Object.keys(game.oracles).sort()).toEqual(['info', 'probe_constant_time', 'probe_optimized']);
  });

  it('reproduces the fixture draws, log odds and example bit with the lab\'s own functions', () => {
    for (const { draws, flip } of fixture.flip_cases) {
      expect(drawFlipProb(CACHE_NOISE, NOISE_UNEVENNESS, scripted(draws))).toBeCloseTo(flip, 12);
    }
    for (const { bit, flip, binary, draws, hits } of fixture.probe_cases) {
      expect(probePositions({ secret: [bit], flips: [flip] }, draws.length, binary, scripted(draws))).toEqual([hits]);
    }
    fixture.log_odds_15.forEach((value, hits) => expect(llr(hits / 15)).toBeCloseTo(value, 12));
    const { counts, majority_ones: ones, majority_bit: majority, weighted_sum: sum, weighted_bit: weighted, true_bit: truth } = fixture.example_bit;
    expect(counts.filter((count) => count / 15 > 0.5)).toHaveLength(ones);
    expect(counts.reduce((total, count) => total + llr(count / 15), 0)).toBeCloseTo(sum, 10);
    expect([majority, weighted, truth]).toEqual([0, 1, 1]);
  });

  it('is won by the weighted vote in fresh games, and the same vote on the constant-time binary loses', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createWeightedVoteChallenge();
      const answer = weightedVote(await probe(game, 'optimized', ROUND_BUDGET), ROUND_BUDGET);
      expect(await game.finish(game.parseResult(answer))).toMatchObject({ won: true, title: 'All 32 bits recovered' });

      const control = createWeightedVoteChallenge();
      const silent = weightedVote(await probe(control, 'constant_time', ROUND_BUDGET), ROUND_BUDGET);
      expect(silent).toEqual(new Array(SECRET_BITS).fill(1));
      const lost = await control.finish(control.parseResult(silent));
      expect(lost.won).toBe(false);
      expect(lost.detail).toContain('All your probes came from the constant-time binary');
    }
  });

  it('deals a new secret and new cache lines for every game', () => {
    const [first, second] = [dealChannel(), dealChannel()];
    expect(first.secret).not.toEqual(second.secret);
    expect(first.flips).not.toEqual(second.flips);
    for (const { secret, flips } of [first, second]) {
      expect(secret).toHaveLength(SECRET_BITS);
      expect(new Set(secret)).toEqual(new Set([0, 1]));
      expect(flips).toHaveLength(POSITIONS);
      // About 3 in 4 positions are on a busy line (0.47 to 0.50); the others are quiet and never misread.
      const busy = flips.filter((flip) => flip >= 0.47 && flip <= 0.5).length;
      expect(busy).toBeGreaterThan(1000);
      expect(busy).toBeLessThan(1160);
      expect(flips.filter((flip) => flip === 0)).toHaveLength(POSITIONS - busy);
    }
  });

  it('reads the lab\'s channel: position p carries bit p // 45, and the constant-time binary always hits', async () => {
    expect([0, 44, 45, 1439].map(bitOfPosition)).toEqual([0, 0, 1, 31]);
    const game = createWeightedVoteChallenge({ channel: quietChannel(pattern) });
    const counts = await probe(game, 'optimized', 4);
    expect(counts).toEqual(Array.from({ length: POSITIONS }, (_, position) => 4 * pattern[Math.floor(position / 45)]!));
    expect(await probe(game, 'constant_time', 3)).toEqual(new Array(POSITIONS).fill(3));
    const outcome = await game.finish(game.parseResult(weightedVote(counts, 4)));
    expect(outcome.won).toBe(true);

    // Every read is new: a line that is misread half the time gives counts from 0 to 15, mostly in between.
    const coin = createWeightedVoteChallenge({ channel: { secret: pattern, flips: new Array<number>(POSITIONS).fill(0.5) } });
    const noisy = await probe(coin, 'optimized', ROUND_BUDGET);
    expect(noisy.every((count) => Number.isInteger(count) && count >= 0 && count <= ROUND_BUDGET)).toBe(true);
    expect(noisy.filter((count) => count > 0 && count < ROUND_BUDGET).length).toBeGreaterThan(1400);
  });

  it('keeps each line for the whole game and draws new reads for every call', async () => {
    const game = createWeightedVoteChallenge();
    const [first, second] = [await probe(game, 'optimized', 7), await probe(game, 'optimized', 7)];
    const unanimous = (count: number): boolean => count === 0 || count === 7;
    // A quiet line reads 0 of 7 or 7 of 7 in every call. A busy line does so in only 1 call in 64.
    const changed = first.filter((count, position) => unanimous(count) && !unanimous(second[position]!)).length;
    expect(changed).toBeLessThan(40);
    expect(first.filter(unanimous).length).toBeGreaterThan(250);
    // Busy lines give different counts from call to call.
    expect(first.filter((count, position) => count !== second[position]).length).toBeGreaterThan(400);
  });

  it('needs every one of the 32 bits, each on its own', () => {
    const secret = pattern;
    expect(evaluateRecovery(secret, [...secret])).toEqual({ wrong: [], won: true });
    for (let bit = 0; bit < SECRET_BITS; bit += 1) {
      const answer = [...secret];
      answer[bit] = 1 - answer[bit]!;
      expect(evaluateRecovery(secret, answer)).toEqual({ wrong: [bit], won: false });
    }
    expect(evaluateRecovery(secret, secret.map((bit) => 1 - bit)).wrong).toHaveLength(32);
  });

  it('names what went wrong in plain words', () => {
    const secret = pattern;
    const one = [...secret];
    one[5] = 1 - one[5]!;
    const two = [...one];
    two[30] = 1 - two[30]!;
    const say = (answer: number[], optimized: number, constant: number): string => {
      const { title, detail } = explainRecovery(secret, answer, { optimized, constant_time: constant });
      return `${title}: ${detail}`;
    };
    expect(say(secret, 15, 0)).toBe('All 32 bits recovered: You used 15 of 15 rounds: 15 on the optimized binary and 0 on the constant-time binary.');
    expect(say(one, 12, 3)).toBe('31 of 32 bits right: Wrong bit, counted from 0: 5. Look at the 45 hit counts of a wrong bit. Some positions are much more certain than others. Does your vote trust them all the same? You used 15 of 15 rounds: 12 on the optimized binary and 3 on the constant-time binary.');
    expect(say(two, 0, 0)).toBe('30 of 32 bits right: Wrong bits, counted from 0: 5, 30. Your program took no probes, so it could only guess. You used 0 of 15 rounds: 0 on the optimized binary and 0 on the constant-time binary.');
    expect(say(two, 0, 15)).toContain('All your probes came from the constant-time binary. There every read is a hit, whatever the bit is, so the counts say nothing about the secret.');
  });

  it('stops the game on a wrong answer, a wrong probe call or too many rounds', async () => {
    const bits = new Array<number>(SECRET_BITS).fill(0);
    expect(readAnswer([...bits.slice(1), 1])).toEqual([...bits.slice(1), 1]);
    expect(readAnswer(bits.map((_, index) => (index === 3 ? -0 : 0)))).toEqual(bits);
    for (const wrong of ['0101', new Uint8Array(32), 7, null, { bits }]) {
      expect(() => readAnswer(wrong)).toThrow('must return a list of 32 numbers, each 0 or 1');
    }
    expect(() => readAnswer(bits.slice(1))).toThrow('must return exactly 32 numbers, but your list has 31');
    expect(() => readAnswer([...bits, 0])).toThrow('your list has 33');
    expect(() => readAnswer([...bits.slice(0, 31), true])).toThrow('position 31 of your list is True or False');
    expect(() => readAnswer([2, ...bits.slice(1, 9), false, ...bits.slice(10)])).toThrow('position 9 of your list is True or False');
    for (const item of [2, -1, 0.5, '1', [1]]) {
      expect(() => readAnswer([...bits.slice(0, 7), item, ...bits.slice(8)])).toThrow('The item at position 7 of your list is not 0 or 1');
    }

    for (const rounds of [0, 16, 1.5, true, '3', [], [3, 4], null]) {
      const game = createWeightedVoteChallenge();
      await expect(game.oracles.probe_optimized!(rounds)).rejects.toThrow('Call oracle.probe_optimized(rounds) with one whole number of rounds from 1 to 15');
    }
    const shared = createWeightedVoteChallenge();
    await probe(shared, 'constant_time', 10);
    await expect(shared.oracles.probe_optimized!(6)).rejects.toThrow('Over budget: this game allows 15 rounds in total, on both binaries together. You have used 10, and this call asks for 6 more.');
    await expect(shared.oracles.info!([])).rejects.toThrow(/ended/);
    const full = createWeightedVoteChallenge();
    for (let round = 0; round < ROUND_BUDGET; round += 1) await probe(full, round % 2 ? 'optimized' : 'constant_time', 1);
    await expect(full.oracles.probe_constant_time!(1)).rejects.toThrow('You have used 15, and this call asks for 1 more');

    await expect(createWeightedVoteChallenge().oracles.info!(1)).rejects.toThrow('nothing between the parentheses');
    const busy = createWeightedVoteChallenge();
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info!([]);
    await expect(busy.oracles.info!([])).rejects.toThrow('at most 8 calls');
  });

  it('records the secret, the answer and the rounds with the result', async () => {
    const game = createWeightedVoteChallenge({ channel: quietChannel(pattern) });
    await probe(game, 'constant_time', 2);
    const counts = await probe(game, 'optimized', 5);
    const answer = weightedVote(counts, 5);
    answer[2] = 1 - answer[2]!;
    const outcome = await game.finish(game.parseResult(answer));
    expect(outcome.won).toBe(false);
    expect(outcome.title).toBe('31 of 32 bits right');
    expect(outcome.record).toEqual({
      secret: pattern,
      returned: answer,
      right: 31,
      wrong_bits: [2],
      rounds_optimized: 5,
      rounds_constant_time: 2,
    });
  });

  it('measures both votes on the same probes: weighted wins every game, majority about 65 in 100', async () => {
    // Theory (fixture): the weighted vote loses about 1 game in 45,000 and the majority vote wins 65.4%.
    // With 200 games the majority count has a standard deviation of 6.7, so 97 to 164 is a band of 5 deviations.
    let weighted = 0;
    let majority = 0;
    const games = 200;
    for (let trial = 0; trial < games; trial += 1) {
      const channel = dealChannel();
      const counts = probePositions(channel, ROUND_BUDGET, 'optimized');
      if (evaluateRecovery(channel.secret, weightedVote(counts, ROUND_BUDGET)).won) weighted += 1;
      if (evaluateRecovery(channel.secret, majorityVote(counts, ROUND_BUDGET)).won) majority += 1;
    }
    expect(fixture.predictions.majority_game_success_15).toBeCloseTo(0.6536, 4);
    expect(weighted).toBeGreaterThanOrEqual(games - 1);
    expect(majority).toBeGreaterThanOrEqual(97);
    expect(majority).toBeLessThanOrEqual(164);
  }, 60_000);
});
