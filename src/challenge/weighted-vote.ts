/**
 * Challenge game: recover 32 secret bits from simulated Flush+Reload probes.
 *
 * Every game deals a new secret and a new cache channel with the lab's own model
 * (src/engine.ts). Each secret bit is copied to 45 codeword positions. Each position
 * gets its own misread chance from `drawFlipProb`, once per game: most positions sit
 * on a busy cache line and read close to 50% hits, the others sit on a quiet line.
 * One read of a position is the lab's `probeRate` with one probe per round.
 *
 *   probe_optimized      the affected build: a hit depends on the secret bit
 *   probe_constant_time  the constant-time build: every read is a hit
 *
 * The student's program sees only hit counts. All randomness comes from the
 * cryptographic generator, so nothing about one game can be computed from another.
 * Nothing here measures a real processor or a real HQC library.
 */

import { createBudgetedGame, type KitJudgement, type StudentGame, type WireValue } from 'crypto-lab-hidden-bit/experiments';

import { drawFlipProb, makeMessage, probeRate, type Rng, type SimParams } from '../engine.ts';

/** How many secret bits a game has. */
export const SECRET_BITS = 32;
/** How many codeword positions carry one secret bit (the lab's "inner-code redundancy"). */
export const POSITIONS_PER_BIT = 45;
export const POSITIONS = SECRET_BITS * POSITIONS_PER_BIT;
/** Rounds per game, for both binaries together. One round reads every position once. */
export const ROUND_BUDGET = 15;
/** The lab's "Cache noise" setting for this game. */
export const CACHE_NOISE = 0.3;
/** The lab's "Noise unevenness" setting: the share of positions on a busy cache line. */
export const NOISE_UNEVENNESS = 0.75;
/** `oracle.info()` is free and always returns the same values. */
export const INFO_LIMIT = 8;

export type Binary = 'optimized' | 'constant_time';
export type RoundsUsed = Record<Binary, number>;

/** Uniform numbers in [0, 1) from the cryptographic generator, fetched in blocks. */
export function cryptoRng(): Rng {
  const block = new Uint32Array(1024);
  let next = block.length;
  return () => {
    if (next === block.length) {
      globalThis.crypto.getRandomValues(block);
      next = 0;
    }
    const value = block[next]!;
    next += 1;
    return value / 4294967296;
  };
}

/** The hidden state of one game. */
export interface Channel {
  /** 32 secret bits, bit 0 first. */
  readonly secret: readonly number[];
  /** The misread chance of every position, fixed for the whole game. */
  readonly flips: readonly number[];
}

/** A new secret and a new cache channel, both drawn with the lab's own functions. */
export function dealChannel(rng: Rng = cryptoRng()): Channel {
  const secret = Array.from(makeMessage(SECRET_BITS, rng));
  const flips = Array.from({ length: POSITIONS }, () => drawFlipProb(CACHE_NOISE, NOISE_UNEVENNESS, rng));
  return { secret, flips };
}

/** Position p carries secret bit p // 45, as in the lab: position = bit * repeats + copy. */
export function bitOfPosition(position: number): number {
  return Math.floor(position / POSITIONS_PER_BIT);
}

/** The lab's settings for one call that reads every position `rounds` times. */
export function channelParams(rounds: number, binary: Binary): SimParams {
  return {
    messageBits: SECRET_BITS,
    repeats: POSITIONS_PER_BIT,
    cacheNoise: CACHE_NOISE,
    noiseSpread: NOISE_UNEVENNESS,
    probes: rounds,
    optimized: binary === 'optimized',
  };
}

/** Read every position `rounds` times and return the hit count of each position. */
export function probePositions(channel: Channel, rounds: number, binary: Binary, rng: Rng = cryptoRng()): number[] {
  const params = channelParams(rounds, binary);
  return channel.flips.map((flip, position) =>
    Math.round(probeRate(channel.secret[bitOfPosition(position)]!, flip, params, rng) * rounds),
  );
}

/** The public facts. The secret and the line of each position are never in here. */
export function publicInfo(): WireValue {
  return {
    bits: SECRET_BITS,
    positions_per_bit: POSITIONS_PER_BIT,
    positions: POSITIONS,
    round_budget: ROUND_BUDGET,
    cache_noise: CACHE_NOISE,
    noise_unevenness: NOISE_UNEVENNESS,
  };
}

export interface RecoveryEvaluation {
  /** Secret bits, counted from 0, where the answer differs. */
  readonly wrong: readonly number[];
  /** Every one of the 32 bits is right. */
  readonly won: boolean;
}

/** All 32 bits must be right. */
export function evaluateRecovery(secret: readonly number[], answer: readonly number[]): RecoveryEvaluation {
  const wrong: number[] = [];
  for (let bit = 0; bit < SECRET_BITS; bit += 1) {
    if (answer[bit] !== secret[bit]) wrong.push(bit);
  }
  return { wrong, won: wrong.length === 0 };
}

/** Say what happened in plain words. The rounds that the program used point to the reason. */
export function explainRecovery(
  secret: readonly number[],
  answer: readonly number[],
  used: Readonly<RoundsUsed>,
): { readonly title: string; readonly detail: string } {
  const { wrong, won } = evaluateRecovery(secret, answer);
  const total = used.optimized + used.constant_time;
  const rounds = `You used ${total} of ${ROUND_BUDGET} rounds: ${used.optimized} on the optimized binary and ${used.constant_time} on the constant-time binary.`;
  if (won) return { title: `All ${SECRET_BITS} bits recovered`, detail: rounds };
  let reason = `Look at the ${POSITIONS_PER_BIT} hit counts of a wrong bit. Some positions are much more certain than others. Does your vote trust them all the same?`;
  if (total === 0) reason = 'Your program took no probes, so it could only guess.';
  else if (used.optimized === 0) {
    reason = 'All your probes came from the constant-time binary. There every read is a hit, whatever the bit is, so the counts say nothing about the secret.';
  }
  return {
    title: `${SECRET_BITS - wrong.length} of ${SECRET_BITS} bits right`,
    detail: `Wrong ${wrong.length === 1 ? 'bit' : 'bits'}, counted from 0: ${wrong.join(', ')}. ${reason} ${rounds}`,
  };
}

/** Check the argument of a probe call. A wrong one ends the game as an error. */
function readRounds(argument: unknown, binary: Binary): number {
  if (typeof argument !== 'number' || !Number.isInteger(argument) || argument < 1 || argument > ROUND_BUDGET) {
    throw new Error(`Call oracle.probe_${binary}(rounds) with one whole number of rounds from 1 to ${ROUND_BUDGET}.`);
  }
  return argument;
}

/** Check the shape of the answer. A wrong shape is an error, never a loss. */
export function readAnswer(raw: unknown): number[] {
  if (!Array.isArray(raw)) {
    throw new Error(`recover(oracle) must return a list of ${SECRET_BITS} numbers, each 0 or 1. Text, bytes and single numbers are not accepted.`);
  }
  if (raw.length !== SECRET_BITS) {
    throw new Error(`recover(oracle) must return exactly ${SECRET_BITS} numbers, but your list has ${raw.length}.`);
  }
  const flag = raw.findIndex((item) => typeof item === 'boolean');
  if (flag !== -1) throw new Error(`The item at position ${flag} of your list is True or False. Use the numbers 0 and 1 instead.`);
  const bad = raw.findIndex((item) => item !== 0 && item !== 1);
  if (bad !== -1) throw new Error(`The item at position ${bad} of your list is not 0 or 1.`);
  return raw.map((item) => (item === 1 ? 1 : 0));
}

export interface WeightedVoteOptions {
  /** A fixed secret and channel for tests. Real games always deal new ones. */
  readonly channel?: Channel;
  /** A fixed generator for tests. Real games use the cryptographic generator. */
  readonly rng?: Rng;
}

/** One fresh game for the browser Challenge. */
export function createWeightedVoteChallenge(options: WeightedVoteOptions = {}): StudentGame<number[]> {
  const rng = options.rng ?? cryptoRng();
  const channel = options.channel ?? dealChannel(rng);
  const used: RoundsUsed = { optimized: 0, constant_time: 0 };
  const probe = (binary: Binary) => ({
    counted: true,
    // Runs first, so a wrong request or one above the budget is refused before anything is read.
    cost(argument: unknown): number {
      const rounds = readRounds(argument, binary);
      const total = used.optimized + used.constant_time;
      if (total + rounds > ROUND_BUDGET) {
        throw new Error(`Over budget: this game allows ${ROUND_BUDGET} rounds in total, on both binaries together. You have used ${total}, and this call asks for ${rounds} more. The game ends as an error, never a win.`);
      }
      return rounds;
    },
    run(argument: unknown): WireValue {
      const rounds = readRounds(argument, binary);
      used[binary] += rounds;
      return probePositions(channel, rounds, binary, rng);
    },
  });

  return createBudgetedGame<number[]>({
    budget: ROUND_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!Array.isArray(argument) || argument.length > 0) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicInfo();
        },
      },
      probe_optimized: probe('optimized'),
      probe_constant_time: probe('constant_time'),
    },
    parseResult: readAnswer,
    judge(answer: number[]): KitJudgement {
      const { won, wrong } = evaluateRecovery(channel.secret, answer);
      return {
        won,
        ...explainRecovery(channel.secret, answer, used),
        record: {
          secret: [...channel.secret],
          returned: answer,
          right: SECRET_BITS - wrong.length,
          wrong_bits: [...wrong],
          rounds_optimized: used.optimized,
          rounds_constant_time: used.constant_time,
        },
      };
    },
  });
}
