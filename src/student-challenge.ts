import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import weightedSolution from '../python/solutions/weighted_vote.py?raw';
import weightedStarter from '../python/starters/weighted_vote.py?raw';
import {
  createWeightedVoteChallenge,
  INFO_LIMIT,
  POSITIONS,
  POSITIONS_PER_BIT,
  ROUND_BUDGET,
  SECRET_BITS,
} from './challenge/weighted-vote.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const API = `def recover(oracle) -> list[int]. oracle.probe_optimized(rounds) reads each of the ${POSITIONS.toLocaleString('en-US')} positions rounds times on the optimized binary. It returns a list of ${POSITIONS.toLocaleString('en-US')} hit counts, each from 0 to rounds. Position p carries secret bit p // ${POSITIONS_PER_BIT}. oracle.probe_constant_time(rounds) does the same on the constant-time binary. rounds is a whole number from 1 to ${ROUND_BUDGET}, and one game allows ${ROUND_BUDGET} rounds in total. oracle.info() returns the sizes and settings of the game.`;

/** The shared quick reference describes programs that return bytes. This exercise returns a list of bits. */
const QUICK_REFERENCE = `In this exercise <code>recover(oracle)</code> returns a list of ${SECRET_BITS} numbers, each <code>0</code> or <code>1</code>. Bit 0 comes first.`;

const READING = [
  {
    href: 'https://doi.org/10.1007/978-3-032-35398-6_8',
    label: 'Dong and Guo, Breaking Optimized HQC (CRYPTO 2026): the attack behind this lab, which decodes with the reliability of each observation',
  },
];

/** The worked program with one change: it reads the constant-time binary. */
const constantTimeSolution = weightedSolution
  .replace('# Spend every round on the optimized binary: only there does a hit depend on the bit.', '# The only change: read the constant-time binary, where every read is a hit.')
  .replace('oracle.probe_optimized(rounds)', 'oracle.probe_constant_time(rounds)');

export const weightedVote: StudentExercise<number[]> = {
  id: 'hqc-weighted-vote',
  label: `Recover ${SECRET_BITS} secret bits from noisy cache probes`,
  description: `Each secret bit is copied to ${POSITIONS_PER_BIT} positions. Most positions sit on a busy cache line and read close to half hits. The others sit on a quiet line and always read the bit correctly. Your program sees only how many reads of each position were hits.`,
  inputHint: `Return a list of ${SECRET_BITS} numbers, each 0 or 1. The first number is bit 0.`,
  apiHint: API,
  metric: {
    kind: 'recovery',
    explanation: `Success is the share of fresh games that you won. A game counts as won only when all ${SECRET_BITS} bits are right. All counts come from the channel model of this lab. The result says nothing about a real processor or a real HQC library.`,
  },
  card: {
    construction: `The toy decoder of this lab touches a cache line for each codeword position that holds a 1. Flush+Reload reads that line as a hit (fast) or a miss (slow). Each of the ${SECRET_BITS} secret bits is copied to ${POSITIONS_PER_BIT} positions. Every position has its own chance of a wrong read, fixed for the whole game. It comes from the lab's own model with Cache noise 0.30 and Noise unevenness 0.75: about 3 in 4 positions share a busy line, where a read is wrong with a chance between 0.47 and 0.50. The other positions sit on a quiet line, where a read is never wrong in this game. On the constant-time binary every read is a hit.`,
    game: `Read hit counts and return the ${SECRET_BITS} secret bits. The secret and the lines stay the same during one game. Every game has a new secret and new lines.`,
    budget: `You may use ${ROUND_BUDGET} rounds per game, on both binaries together. One round reads every position once, so ${ROUND_BUDGET} rounds give ${ROUND_BUDGET} probes per position. One call can take several rounds. Reading oracle.info() is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict: 'Before you run anything, decide how many of 10 games a majority vote of the 45 positions will win, how many a weighted vote will win with the same counts, and how many the weighted vote will win on the constant-time binary.',
    notes: ['Print the counts of one bit and look at them before you write a vote. Which counts can a quiet line give? How often does a busy line give the same counts?'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: weightedStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: weightedSolution,
    title: 'Weigh each position by its log odds',
    prediction: 'Nearly every fresh game is won. A calculation gives about 1 lost game in 45,000. A majority vote on the same counts wins about 65 games in 100. The same program on the constant-time binary wins about 1 game in 4 billion.',
    explanation: 'A majority vote turns each position into one 0 or 1 and counts all 45 positions the same. About 34 of them sit on a busy line and vote almost like a coin, so together they can outvote the 11 or so quiet positions, which are always right. The weighted vote keeps the counts. A position that read 15 hits or none gets the weight +6.9 or −6.9. A busy position near half hits gets a weight close to 0. So the quiet positions decide. With 15 rounds the weighted vote loses a game only when some bit has no quiet position, or just one that the busy noise outweighs. A majority vote would need about 500 rounds to win 9,999 games in 10,000, more than 30 times as many probes. Adding up all hits of a bit also keeps the counts: it is a weighted vote too, in which each position counts with its hits minus 7.5, half of its 15 reads. It wins about 999 games in 1,000. It loses more often than the log odds vote, because the busy positions still move the sum a little. On the constant-time binary every count is 15. Every bit then gets the same large positive score, and the answer is 32 ones. It is right only for the one secret in about 4 billion that is all ones.',
    extension: {
      source: UNUSED_JAVASCRIPT,
      pythonSource: constantTimeSolution,
      title: 'The same program on the constant-time binary',
      prediction: 'About 1 game in 4 billion is won, so expect 0 wins.',
      explanation: 'Only the name of the probe changes. Every read is a hit, so all counts are 15 and the program answers 1 for every bit. About half of the bits are right by chance, but a win needs all 32.',
    },
  },
  createGame: () => createWeightedVoteChallenge(),
};

export function mountHqcTimingChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [weightedVote],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Recover ${SECRET_BITS} secret bits from simulated cache probes, and measure how much a weight for each position helps.`,
    intro:
      'In the Flush+Reload Oracle above, you compared a majority vote with a weighted vote on a few toy bits. Here you write the vote yourself in Python. Your program reads hit counts from many copies of each secret bit, and most copies are almost pure noise. You measure how often your program recovers every bit, and then you run the same program on the constant-time binary.',
    rules: `Every game makes a new secret and new cache lines. You win a game when all ${SECRET_BITS} bits that you return are right. One wrong bit loses the game. A program that only guesses wins about 1 game in 4 billion. An exception, a wrong call, more than ${ROUND_BUDGET} rounds, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new secret. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows each call that your program made and the hit counts that it received. A long list of counts is shortened.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down how many of 10 games each of these will win: a majority vote, a weighted vote, and the weighted vote on the constant-time binary.',
        'Run the starter and read the printed counts. Find positions that read 15 or 0, and positions that read close to 7 or 8. Explain which of them say more about the bit.',
        'Write a majority vote, in which each position first becomes one 0 or 1, and run it with 20 games. Then write the weighted vote and run it with 20 games. Compare both results with your prediction.',
        'In your weighted program, replace probe_optimized with probe_constant_time. Predict the result, then run it.',
        'Explain why the weighted vote needs far fewer rounds than the majority vote, and why more rounds cannot help on the constant-time binary.',
      ],
      handIn: 'Hand in your two programs, the exported results of each run and your answer to the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'hqc-timing-break-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'hqc-timing-break-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // The shared panel calls a second worked program an extended attack. Here it is the control.
      const control = mounted.querySelector('#student-load-extension');
      if (control) control.textContent = 'Load the constant-time version';
      mounted.querySelector('#student-extension .student-reference-code')?.setAttribute('aria-label', 'Worked program on the constant-time binary');
      // The section and the box inside it carry the same name. A screen reader needs two different names.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
