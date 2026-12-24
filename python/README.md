# HQC Timing Break Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-hqc-timing-break/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/weighted_vote.py` and read it. It already reads the cache and prints the hit
   counts of two secret bits.
2. Run it. It answers 0 for every bit, so it wins no games yet.

   ```sh
   python3 run_game.py starters/weighted_vote.py
   ```

3. Change the program until it wins nearly every game.

On Windows, type `py` instead of `python3`.

## The game

Every game makes a new secret of 32 bits. Each bit is copied to 45 positions of a toy codeword,
so there are 1,440 positions. Position `p` carries secret bit `p // 45`: positions 0 to 44 carry
bit 0, positions 45 to 89 carry bit 1, and so on.

The leaking decoder touches a cache line for each position that holds a 1. One read of a
position with Flush+Reload is a hit (a fast read) or a miss (a slow read). Each position has its
own chance of a wrong read, and that chance stays the same for the whole game:

- about 3 in 4 positions share a busy cache line. A read there is wrong with a chance between
  0.47 and 0.50, so it is close to a coin flip;
- the other positions sit on a quiet line. With the settings of this game, a read there is never
  wrong.

You do not know which position is which. These are the lab's settings "Cache noise" 0.30 and
"Noise unevenness" 0.75.

| Your program calls | It receives |
| --- | --- |
| `oracle.info()` | the sizes and settings of the game (free, up to 8 calls) |
| `oracle.probe_optimized(rounds)` | 1,440 whole numbers: for each position, how many of `rounds` new reads were hits on the optimized binary, the one that leaks |
| `oracle.probe_constant_time(rounds)` | the same for the constant-time binary, where every read is a hit |

`rounds` is a whole number from 1 to 15. One round reads every position once, so 15 rounds
give 15 probes per position. Each hit count is a whole number from 0 to `rounds`. A game allows
15 rounds in total, on both binaries together. A call that asks for more stops the game as an
error. The lines stay the same in all calls of one game, and every call makes new reads.

`recover(oracle)` must return a list of 32 numbers, each 0 or 1, with bit 0 first. You win a
game when all 32 bits are right. One wrong bit loses the game. A wrong return type, a wrong
call or too many rounds stops the run as an error. It is never counted as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What to expect

- A program that guesses, or answers the same bits every time, wins about 1 game in 4 billion.
- A majority vote, in which every position says 0 or 1 and each of the 45 positions counts the
  same, wins about 65 games in 100 with all 15 rounds.
- Adding up all hits of a bit keeps the counts too. It is also a weighted vote, in which each
  position counts with its hits minus 7.5 (half of its 15 reads), and it wins about 999 games
  in 1,000.
- A vote that gives each position a weight for how certain it is wins nearly every game. The
  lab's weight is the log odds `log(p / (1 - p))`, where `p` is the share of hits, kept between
  0.001 and 0.999.
- The same program on the constant-time binary wins about 1 game in 4 billion again.

## What is in the kit

- `starters/weighted_vote.py`: a program for you to finish.
- `solutions/weighted_vote.py`: one worked answer. Try it yourself first.
- `oracle.py`: the channel model of the lab and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a classroom model with tiny sizes. It measures no real processor and no real HQC library.
