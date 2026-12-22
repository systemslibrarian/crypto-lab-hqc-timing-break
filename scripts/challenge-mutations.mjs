/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/weighted-vote.ts';
export const testFile = 'src/challenge/weighted-vote.test.ts';

const contract = 'pins the sizes, the round budget, the lab settings and what info() discloses';
const fresh = 'is won by the weighted vote in fresh games, and the same vote on the constant-time binary loses';
const newGame = 'deals a new secret and new cache lines for every game';
const channel = "reads the lab's channel: position p carries bit p // 45, and the constant-time binary always hits";
const lines = 'keeps each line for the whole game and draws new reads for every call';
const bits = 'needs every one of the 32 bits, each on its own';
const explain = 'names what went wrong in plain words';
const errors = 'stops the game on a wrong answer, a wrong probe call or too many rounds';
const record = 'records the secret, the answer and the rounds with the result';

export const mutations = [
  // The win condition: every one of the 32 bits.
  { name: 'the last bit is not checked', owner: bits,
    before: 'for (let bit = 0; bit < SECRET_BITS; bit += 1) {',
    after: 'for (let bit = 0; bit < SECRET_BITS - 1; bit += 1) {' },
  { name: 'the first bit is not checked', owner: bits,
    before: 'let bit = 0; bit < SECRET_BITS;',
    after: 'let bit = 1; bit < SECRET_BITS;' },
  { name: 'one wrong bit still wins', owner: bits,
    before: 'return { wrong, won: wrong.length === 0 };',
    after: 'return { wrong, won: wrong.length <= 1 };' },
  { name: 'the answer is compared with itself', owner: fresh,
    before: 'const { won, wrong } = evaluateRecovery(channel.secret, answer);',
    after: 'const { won, wrong } = evaluateRecovery(answer, answer);' },

  // Fresh randomness: the secret, the lines and every read.
  { name: 'every game has the same secret', owner: newGame,
    before: 'const secret = Array.from(makeMessage(SECRET_BITS, rng));',
    after: 'const secret = Array.from(makeMessage(SECRET_BITS, () => 0.25));' },
  { name: 'every game has the same lines', owner: newGame,
    before: 'drawFlipProb(CACHE_NOISE, NOISE_UNEVENNESS, rng)',
    after: 'drawFlipProb(CACHE_NOISE, NOISE_UNEVENNESS, () => 0.5)' },
  { name: 'the generator returns the same number every time', owner: newGame,
    before: 'globalThis.crypto.getRandomValues(block);',
    after: 'block.fill(123456789);' },
  { name: 'reads are not random', owner: lines,
    before: 'probeRate(channel.secret[bitOfPosition(position)]!, flip, params, rng)',
    after: 'probeRate(channel.secret[bitOfPosition(position)]!, flip, params, () => 0.5)' },
  { name: 'the lines are drawn again for every call', owner: lines,
    before: 'return probePositions(channel, rounds, binary, rng);',
    after: 'return probePositions({ secret: channel.secret, flips: dealChannel(rng).flips }, rounds, binary, rng);' },

  // The lab's channel and the two binaries.
  { name: 'the constant-time binary leaks', owner: channel,
    before: "optimized: binary === 'optimized',",
    after: 'optimized: true,' },
  { name: 'the optimized binary is silent', owner: channel,
    before: "optimized: binary === 'optimized',",
    after: 'optimized: false,' },
  { name: 'the bits are interleaved', owner: channel,
    before: 'return Math.floor(position / POSITIONS_PER_BIT);',
    after: 'return position % SECRET_BITS;' },

  // The sizes and settings that the page states.
  { name: 'fewer secret bits', owner: contract,
    before: 'export const SECRET_BITS = 32;',
    after: 'export const SECRET_BITS = 24;' },
  { name: 'more positions per bit', owner: contract,
    before: 'export const POSITIONS_PER_BIT = 45;',
    after: 'export const POSITIONS_PER_BIT = 47;' },
  { name: 'one more round', owner: contract,
    before: 'export const ROUND_BUDGET = 15;',
    after: 'export const ROUND_BUDGET = 16;' },
  { name: 'more cache noise', owner: contract,
    before: 'export const CACHE_NOISE = 0.3;',
    after: 'export const CACHE_NOISE = 0.45;' },
  { name: 'fewer busy lines', owner: contract,
    before: 'export const NOISE_UNEVENNESS = 0.75;',
    after: 'export const NOISE_UNEVENNESS = 0.5;' },
  { name: 'more free info() calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },

  // What info() discloses.
  { name: 'info() states the wrong number of bits', owner: contract,
    before: 'bits: SECRET_BITS,',
    after: 'bits: 31,' },
  { name: 'info() states the wrong layout', owner: contract,
    before: 'positions_per_bit: POSITIONS_PER_BIT,',
    after: 'positions_per_bit: 40,' },
  { name: 'info() states the wrong number of positions', owner: contract,
    before: 'positions: POSITIONS,',
    after: 'positions: 1400,' },
  { name: 'info() hides the round budget', owner: contract,
    before: 'round_budget: ROUND_BUDGET,',
    after: 'round_budget: 0,' },
  { name: 'info() states the wrong noise', owner: contract,
    before: 'cache_noise: CACHE_NOISE,',
    after: 'cache_noise: 0,' },
  { name: 'info() states the wrong unevenness', owner: contract,
    before: 'noise_unevenness: NOISE_UNEVENNESS,',
    after: 'noise_unevenness: 0.5,' },

  // The round budget and the probe calls.
  { name: 'the round budget is not enforced', owner: errors,
    before: 'if (total + rounds > ROUND_BUDGET) {',
    after: 'if (total + rounds > ROUND_BUDGET + 5) {' },
  { name: 'rounds on the constant-time binary are free', owner: errors,
    before: 'const total = used.optimized + used.constant_time;\n      if (total + rounds',
    after: 'const total = used.optimized;\n      if (total + rounds' },
  { name: 'rounds are not counted', owner: errors,
    before: 'used[binary] += rounds;',
    after: 'used[binary] += 0;' },
  { name: 'zero rounds are accepted', owner: errors,
    before: 'argument < 1 ||',
    after: 'argument < 0 ||' },
  { name: 'part of a round is accepted', owner: errors,
    before: "typeof argument !== 'number' || !Number.isInteger(argument) ||",
    after: "typeof argument !== 'number' ||" },
  { name: 'the info() limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!Array.isArray(argument) || argument.length > 0) throw',
    after: 'if (false && !Array.isArray(argument)) throw' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'text is accepted as an answer', owner: errors,
    before: 'if (!Array.isArray(raw)) {',
    after: "if (raw === null || typeof raw === 'number') {" },
  { name: 'any length near 32 is accepted', owner: errors,
    before: 'if (raw.length !== SECRET_BITS) {',
    after: 'if (raw.length > SECRET_BITS + 1 || raw.length < SECRET_BITS - 1) {' },
  { name: 'True and False are accepted', owner: errors,
    before: "const flag = raw.findIndex((item) => typeof item === 'boolean');",
    after: 'const flag = -1;' },
  { name: 'any number is accepted as a bit', owner: errors,
    before: 'const bad = raw.findIndex((item) => item !== 0 && item !== 1);',
    after: "const bad = raw.findIndex((item) => typeof item !== 'number' && typeof item !== 'boolean');" },

  // The explanation and the record.
  { name: 'the constant-time reason is never given', owner: explain,
    before: 'else if (used.optimized === 0) {',
    after: 'else if (used.optimized < 0) {' },
  { name: 'the no-probe reason is never given', owner: explain,
    before: 'if (total === 0) reason =',
    after: 'if (total < 0) reason =' },
  // Added in review: the counts, the parsed answer, the title and the record.
  { name: "counts are hit rates, not counts", owner: channel,
    before: ", flip, params, rng) * rounds),",
    after: ", flip, params, rng))," },
  { name: "a probe call reads one round only", owner: channel,
    before: "const params = channelParams(rounds, binary);",
    after: "const params = channelParams(1, binary);" },
  { name: "every answer item is read as 0", owner: errors,
    before: "return raw.map((item) => (item === 1 ? 1 : 0));",
    after: "return raw.map(() => 0);" },
  { name: "the record shows the secret as the answer", owner: record,
    before: "returned: answer,",
    after: "returned: [...channel.secret]," },
  { name: "the record hides the wrong bits", owner: record,
    before: "wrong_bits: [...wrong],",
    after: "wrong_bits: []," },
  { name: "the title counts one bit too many", owner: explain,
    before: "title: `${SECRET_BITS - wrong.length} of ${SECRET_BITS} bits right`",
    after: "title: `${SECRET_BITS - wrong.length + 1} of ${SECRET_BITS} bits right`" },
  { name: 'the record mixes up the rounds', owner: record,
    before: 'rounds_constant_time: used.constant_time,',
    after: 'rounds_constant_time: used.optimized,' },
];
