"""The HQC Timing Break game: recover 32 secret bits from simulated cache probes.

Every game makes a new secret of 32 bits. Each bit is copied to 45 positions of a toy
codeword. The leaking decoder touches a cache line for every position that holds a 1, and
you can watch that line with Flush+Reload: a fast read (a hit) or a slow read (a miss).

Each position has its own misread chance, fixed for the whole game. About 3 in 4 positions
share a busy cache line, so their reads are close to a coin flip. The other positions sit on
a quiet line and are read without a single mistake in this game. You do not know which
position is which.

This file is a separate Python version of the lab's channel model (src/engine.ts on the page)
and of the rules of the Challenge. It uses only the Python standard library. It is a classroom
model: it measures no real processor and no real HQC library.
"""

import secrets
import struct
from collections import namedtuple

EXERCISES = ("weighted-vote",)
SECRET_BITS = 32
POSITIONS_PER_BIT = 45
POSITIONS = SECRET_BITS * POSITIONS_PER_BIT
ROUND_BUDGET = 15
CACHE_NOISE = 0.3
NOISE_UNEVENNESS = 0.75
INFO_LIMIT = 8
BINARIES = ("optimized", "constant_time")

Channel = namedtuple("Channel", "secret flips")
Result = namedtuple("Result", "won title detail record")


class CryptoRandom:
    """Uniform numbers in [0, 1) from the operating system's cryptographic generator."""

    def __init__(self):
        self._block = ()
        self._next = 0

    def __call__(self):
        if self._next == len(self._block):
            self._block = struct.unpack("<1024I", secrets.token_bytes(4096))
            self._next = 0
        value = self._block[self._next]
        self._next += 1
        return value / 4294967296


def make_message(bits, rng):
    """The lab's makeMessage: each bit is 1 when a draw is below one half."""
    return [1 if rng() < 0.5 else 0 for _ in range(bits)]


def draw_flip(mean, spread, rng):
    """The lab's drawFlipProb: the misread chance of one position.

    With chance `spread` the position shares a busy line: 0.5 - 0.03u, between 0.47 and 0.50.
    Otherwise it is on a quiet line with misread chance quiet * (0.5 + u), where quiet is chosen
    so that the average stays `mean`. With this game's settings quiet is 0.
    """
    s = max(0.0, min(1.0, spread))
    if s <= 0:
        return max(0.0, min(0.5, mean))
    quiet = max(0.0, (mean - s * 0.5) / (1 - s))
    if rng() < s:
        return max(0.0, min(0.5, 0.5 - 0.03 * rng()))
    return max(0.0, min(0.5, quiet * (0.5 + rng())))


def read_hits(bit, flip, rounds, binary, rng):
    """The lab's probeRate, counted: how many of `rounds` reads of one position were hits.

    On the optimized binary a read is a hit with chance 1 - flip when the bit is 1, and with
    chance flip when it is 0. On the constant-time binary every read is a hit.
    """
    p_hit = (1 - flip if bit == 1 else flip) if binary == "optimized" else 1
    return sum(1 for _ in range(rounds) if rng() < p_hit)


def deal_channel(rng):
    """A new secret and a new misread chance for every position."""
    secret = make_message(SECRET_BITS, rng)
    flips = [draw_flip(CACHE_NOISE, NOISE_UNEVENNESS, rng) for _ in range(POSITIONS)]
    return Channel(secret, flips)


def probe_positions(channel, rounds, binary, rng):
    """Read every position `rounds` times. Position p carries secret bit p // 45."""
    return [
        read_hits(channel.secret[position // POSITIONS_PER_BIT], flip, rounds, binary, rng)
        for position, flip in enumerate(channel.flips)
    ]


def public_info():
    return {
        "bits": SECRET_BITS,
        "positions_per_bit": POSITIONS_PER_BIT,
        "positions": POSITIONS,
        "round_budget": ROUND_BUDGET,
        "cache_noise": CACHE_NOISE,
        "noise_unevenness": NOISE_UNEVENNESS,
    }


def read_answer(raw):
    """Check the shape of the answer in the same order as the page. A wrong shape is an error."""
    if not isinstance(raw, (list, tuple)):
        raise TypeError(
            f"recover(oracle) must return a list of {SECRET_BITS} numbers, each 0 or 1. "
            "Text, bytes and single numbers are not accepted."
        )
    if len(raw) != SECRET_BITS:
        raise ValueError(f"recover(oracle) must return exactly {SECRET_BITS} numbers, but your list has {len(raw)}.")
    for index, item in enumerate(raw):
        if isinstance(item, bool):
            raise TypeError(f"The item at position {index} of your list is True or False. Use the numbers 0 and 1 instead.")
    for index, item in enumerate(raw):
        # The page receives 1.0 as the number 1, so 1.0 and 0.0 count as 1 and 0 here too.
        if not isinstance(item, (int, float)) or item not in (0, 1):
            raise ValueError(f"The item at position {index} of your list is not 0 or 1.")
    return [1 if item == 1 else 0 for item in raw]


def evaluate(secret, answer):
    """Return the wrong bits, counted from 0. The game is won when there are none."""
    return [bit for bit in range(SECRET_BITS) if answer[bit] != secret[bit]]


def explain(secret, answer, used):
    wrong = evaluate(secret, answer)
    total = used["optimized"] + used["constant_time"]
    rounds = (
        f"You used {total} of {ROUND_BUDGET} rounds: {used['optimized']} on the optimized binary "
        f"and {used['constant_time']} on the constant-time binary."
    )
    if not wrong:
        return f"All {SECRET_BITS} bits recovered", rounds
    reason = (
        f"Look at the {POSITIONS_PER_BIT} hit counts of a wrong bit. Some positions are much more "
        "certain than others. Does your vote trust them all the same?"
    )
    if total == 0:
        reason = "Your program took no probes, so it could only guess."
    elif used["optimized"] == 0:
        reason = (
            "All your probes came from the constant-time binary. There every read is a hit, whatever "
            "the bit is, so the counts say nothing about the secret."
        )
    word = "bit" if len(wrong) == 1 else "bits"
    listed = ", ".join(str(bit) for bit in wrong)
    return f"{SECRET_BITS - len(wrong)} of {SECRET_BITS} bits right", f"Wrong {word}, counted from 0: {listed}. {reason} {rounds}"


def _argument(args):
    """One argument arrives as itself, none or several as a list, as on the page."""
    return args[0] if len(args) == 1 else list(args)


def _read_rounds(argument, binary):
    whole = isinstance(argument, int) or (isinstance(argument, float) and argument.is_integer())
    if isinstance(argument, bool) or not whole or not 1 <= argument <= ROUND_BUDGET:
        raise ValueError(f"Call oracle.probe_{binary}(rounds) with one whole number of rounds from 1 to {ROUND_BUDGET}.")
    return int(argument)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="weighted-vote", channel=None, rng=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._rng = rng or CryptoRandom()
        self._channel = channel or deal_channel(self._rng)
        self._used = {"optimized": 0, "constant_time": 0}
        self._info_calls = 0

    def info(self, *args):
        """The public facts of this game. Free, at most 8 calls."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        argument = _argument(args)
        if not isinstance(argument, (list, tuple)) or argument:
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return public_info()

    def probe_optimized(self, *args):
        """Read every position `rounds` times on the optimized binary. Returns 1,440 hit counts."""
        return self._probe("optimized", args)

    def probe_constant_time(self, *args):
        """Read every position `rounds` times on the constant-time binary. Returns 1,440 hit counts."""
        return self._probe("constant_time", args)

    def _probe(self, binary, args):
        rounds = _read_rounds(_argument(args), binary)
        total = self._used["optimized"] + self._used["constant_time"]
        if total + rounds > ROUND_BUDGET:
            raise RuntimeError(
                f"Over budget: this game allows {ROUND_BUDGET} rounds in total, on both binaries together. "
                f"You have used {total}, and this call asks for {rounds} more. The game ends as an error, never a win."
            )
        self._used[binary] += rounds
        return probe_positions(self._channel, rounds, binary, self._rng)

    def finish(self, answer):
        answer = read_answer(answer)
        wrong = evaluate(self._channel.secret, answer)
        title, detail = explain(self._channel.secret, answer, self._used)
        record = {
            "secret": list(self._channel.secret),
            "returned": answer,
            "right": SECRET_BITS - len(wrong),
            "wrong_bits": wrong,
            "rounds_optimized": self._used["optimized"],
            "rounds_constant_time": self._used["constant_time"],
        }
        return Result(not wrong, title, detail, record)


def create_game(exercise):
    return Game(exercise)

