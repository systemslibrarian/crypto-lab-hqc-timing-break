"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "weighted-vote.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "weighted_vote.py").read_text(encoding="utf-8")
CONTROL = SOLUTION.replace("counts = oracle.probe_optimized(rounds)", "counts = oracle.probe_constant_time(rounds)")
MAJORITY = SOLUTION.replace(
    "score = sum(weight(hits, rounds) for hits in mine)",
    "score = sum(1 if 2 * hits > rounds else -1 for hits in mine)",
)
PATTERN = [1 if bit % 3 == 0 else 0 for bit in range(32)]


def scripted(draws):
    """A generator that returns the listed numbers and then refuses."""
    values = iter(draws)

    def draw():
        try:
            return next(values)
        except StopIteration:
            raise AssertionError("the scripted draws ran out") from None

    return draw


def quiet_channel(secret):
    """Every line quiet, so each count is exactly rounds times the bit."""
    return oracle.Channel(list(secret), [0.0] * oracle.POSITIONS)


def assert_same_counts(test, actual, expected):
    """Compare two lists of 1,440 counts without unittest's slow line-by-line difference."""
    test.assertEqual(len(actual), len(expected))
    test.assertEqual([position for position, (a, b) in enumerate(zip(actual, expected)) if a != b][:5], [])


def program(source):
    path = ROOT / "solutions" / "weighted_vote.py"
    code = compile(source, str(path), "exec")

    def start():
        namespace = {"__name__": "__student__"}
        exec(code, namespace)
        return namespace["recover"]

    return start


def solution_namespace():
    namespace = {"__name__": "__student__"}
    exec(compile(SOLUTION, "weighted_vote.py", "exec"), namespace)
    return namespace


class FixtureTests(unittest.TestCase):
    def test_sizes_and_settings_match_the_fixture(self):
        self.assertEqual(
            (oracle.SECRET_BITS, oracle.POSITIONS_PER_BIT, oracle.POSITIONS, oracle.ROUND_BUDGET),
            (FIXTURE["bits"], FIXTURE["positions_per_bit"], FIXTURE["positions"], FIXTURE["round_budget"]),
        )
        self.assertEqual((oracle.CACHE_NOISE, oracle.NOISE_UNEVENNESS), (FIXTURE["cache_noise"], FIXTURE["noise_unevenness"]))
        self.assertEqual(oracle.INFO_LIMIT, 8)

    def test_channel_draws_are_reproduced(self):
        for case in FIXTURE["flip_cases"]:
            flip = oracle.draw_flip(oracle.CACHE_NOISE, oracle.NOISE_UNEVENNESS, scripted(case["draws"]))
            self.assertAlmostEqual(flip, case["flip"], places=12)
        for case in FIXTURE["probe_cases"]:
            hits = oracle.read_hits(case["bit"], case["flip"], len(case["draws"]), case["binary"], scripted(case["draws"]))
            self.assertEqual(hits, case["hits"], case)

    def test_the_solution_weights_and_the_example_bit(self):
        weight = solution_namespace()["weight"]
        for hits, value in enumerate(FIXTURE["log_odds_15"]):
            self.assertAlmostEqual(weight(hits, 15), value, places=12)
        example = FIXTURE["example_bit"]
        counts = example["counts"]
        self.assertEqual(sum(1 for hits in counts if 2 * hits > 15), example["majority_ones"])
        self.assertAlmostEqual(sum(weight(hits, 15) for hits in counts), example["weighted_sum"], places=10)
        self.assertEqual((example["majority_bit"], example["weighted_bit"], example["true_bit"]), (0, 1, 1))


class GameTests(unittest.TestCase):
    def test_info_is_public_and_limited(self):
        game = oracle.Game()
        expected = {"bits": 32, "positions_per_bit": 45, "positions": 1440, "round_budget": 15, "cache_noise": 0.3, "noise_unevenness": 0.75}
        self.assertEqual(game.info(), expected)
        self.assertEqual(game.info([]), expected)
        with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
            oracle.Game().info(1)
        for _ in range(oracle.INFO_LIMIT - 2):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        oracle_view, _ = run_game.open_oracle(oracle.Game())
        self.assertEqual(repr(oracle_view), "<oracle: info, probe_constant_time, probe_optimized>")

    def test_position_p_carries_bit_p_div_45_and_constant_time_always_hits(self):
        game = oracle.Game(channel=quiet_channel(PATTERN))
        counts = game.probe_optimized(4)
        assert_same_counts(self, counts, [4 * PATTERN[position // 45] for position in range(oracle.POSITIONS)])
        assert_same_counts(self, game.probe_constant_time(3), [3] * oracle.POSITIONS)
        # Every read is new: a line that is misread half the time gives counts from 0 to 15, mostly in between.
        coin = oracle.Game(channel=oracle.Channel(list(PATTERN), [0.5] * oracle.POSITIONS)).probe_optimized(15)
        self.assertTrue(all(isinstance(count, int) and 0 <= count <= 15 for count in coin))
        self.assertGreater(sum(1 for count in coin if 0 < count < 15), 1400)

    def test_every_game_is_new_and_keeps_its_lines(self):
        first, second = oracle.deal_channel(oracle.CryptoRandom()), oracle.deal_channel(oracle.CryptoRandom())
        self.assertNotEqual(first.secret, second.secret)
        self.assertNotEqual(first.flips, second.flips)
        for channel in (first, second):
            busy = sum(1 for flip in channel.flips if 0.47 <= flip <= 0.5)
            self.assertTrue(1000 < busy < 1160, busy)
            self.assertEqual(sum(1 for flip in channel.flips if flip == 0), oracle.POSITIONS - busy)
            self.assertEqual(set(channel.secret), {0, 1})
        game = oracle.Game()
        one, two = game.probe_optimized(7), game.probe_optimized(7)
        unanimous = {0, 7}
        changed = sum(1 for a, b in zip(one, two) if a in unanimous and b not in unanimous)
        self.assertLess(changed, 40)
        self.assertGreater(sum(1 for a in one if a in unanimous), 250)
        self.assertGreater(sum(1 for a, b in zip(one, two) if a != b), 400)

    def test_every_bit_counts_on_its_own(self):
        self.assertEqual(oracle.evaluate(PATTERN, PATTERN), [])
        for bit in range(32):
            answer = list(PATTERN)
            answer[bit] = 1 - answer[bit]
            self.assertEqual(oracle.evaluate(PATTERN, answer), [bit])

    def test_the_explanations_match_the_page(self):
        one = list(PATTERN)
        one[5] = 1 - one[5]
        two = list(one)
        two[30] = 1 - two[30]

        def say(answer, optimized, constant):
            title, detail = oracle.explain(PATTERN, answer, {"optimized": optimized, "constant_time": constant})
            return f"{title}: {detail}"

        self.assertEqual(say(PATTERN, 15, 0), "All 32 bits recovered: You used 15 of 15 rounds: 15 on the optimized binary and 0 on the constant-time binary.")
        self.assertEqual(
            say(one, 12, 3),
            "31 of 32 bits right: Wrong bit, counted from 0: 5. Look at the 45 hit counts of a wrong bit. Some positions are much more certain than others. Does your vote trust them all the same? You used 15 of 15 rounds: 12 on the optimized binary and 3 on the constant-time binary.",
        )
        self.assertEqual(
            say(two, 0, 0),
            "30 of 32 bits right: Wrong bits, counted from 0: 5, 30. Your program took no probes, so it could only guess. You used 0 of 15 rounds: 0 on the optimized binary and 0 on the constant-time binary.",
        )
        self.assertIn("All your probes came from the constant-time binary. There every read is a hit, whatever the bit is, so the counts say nothing about the secret.", say(two, 0, 15))

    def test_wrong_answers_are_errors_in_the_order_of_the_page(self):
        bits = [0] * 32
        self.assertEqual(oracle.read_answer(tuple(bits)), bits)
        self.assertEqual(oracle.read_answer([1.0] + [0.0] * 30 + [-0.0]), [1] + [0] * 31)
        for wrong in ("0101", b"\x00" * 32, 7, {"bits": bits}):
            with self.assertRaisesRegex(TypeError, "must return a list of 32 numbers, each 0 or 1"):
                oracle.read_answer(wrong)
        with self.assertRaisesRegex(ValueError, "must return exactly 32 numbers, but your list has 31"):
            oracle.read_answer(bits[1:])
        with self.assertRaisesRegex(ValueError, "but your list has 33"):
            oracle.read_answer(bits + [0])
        with self.assertRaisesRegex(TypeError, "position 31 of your list is True or False"):
            oracle.read_answer(bits[:31] + [True])
        with self.assertRaisesRegex(TypeError, "position 9 of your list is True or False"):
            oracle.read_answer([2] + bits[1:9] + [False] + bits[10:])
        for item in (2, -1, 0.5, "1", [1], None):
            with self.assertRaisesRegex(ValueError, "The item at position 7 of your list is not 0 or 1"):
                oracle.read_answer(bits[:7] + [item] + bits[8:])

    def test_wrong_probe_calls_and_too_many_rounds_are_errors(self):
        for arguments in ((0,), (16,), (1.5,), (True,), ("3",), (), ([3],), (3, 4)):
            with self.assertRaisesRegex(ValueError, r"Call oracle.probe_optimized\(rounds\) with one whole number of rounds from 1 to 15"):
                oracle.Game().probe_optimized(*arguments)
        self.assertEqual(len(oracle.Game().probe_optimized(2.0)), oracle.POSITIONS)
        game = oracle.Game()
        game.probe_constant_time(10)
        with self.assertRaisesRegex(RuntimeError, "Over budget: this game allows 15 rounds in total, on both binaries together. You have used 10, and this call asks for 6 more."):
            game.probe_optimized(6)
        full = oracle.Game()
        for round_number in range(15):
            (full.probe_optimized if round_number % 2 else full.probe_constant_time)(1)
        with self.assertRaisesRegex(RuntimeError, "You have used 15, and this call asks for 1 more"):
            full.probe_constant_time(1)

    def test_the_first_broken_rule_ends_the_game_even_when_caught(self):
        def sneaky(view):
            try:
                view.probe_optimized(16)
            except ValueError:
                pass
            return [0] * 32

        with self.assertRaisesRegex(ValueError, "from 1 to 15"):
            run_game.play(sneaky, "weighted-vote")

    def test_the_record_lists_the_secret_the_answer_and_the_rounds(self):
        game = oracle.Game(channel=quiet_channel(PATTERN))
        game.probe_constant_time(2)
        counts = game.probe_optimized(5)
        answer = [1 if counts[bit * 45] == 5 else 0 for bit in range(32)]
        answer[2] = 1 - answer[2]
        result = game.finish(answer)
        self.assertEqual((result.won, result.title), (False, "31 of 32 bits right"))
        self.assertEqual(
            result.record,
            {"secret": PATTERN, "returned": answer, "right": 31, "wrong_bits": [2], "rounds_optimized": 5, "rounds_constant_time": 2},
        )


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_starter_do_not(self):
        for _ in range(2):
            self.assertTrue(run_game.play(program(SOLUTION)(), "weighted-vote").won)
            lost = run_game.play(program(CONTROL)(), "weighted-vote")
            self.assertFalse(lost.won)
            self.assertIn("All your probes came from the constant-time binary", lost.detail)
        starter = run_game.load_program(ROOT / "starters" / "weighted_vote.py")
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertFalse(run_game.play(starter(), "weighted-vote").won)
        self.assertIn("bit 0: [", printed.getvalue())

    def test_the_majority_vote_loses_some_games_on_the_same_budget(self):
        # Theory: 65.4% (fixture). 40 games: mean 26.1, deviation 3.0; all 40 would happen once in 25 million runs.
        self.assertAlmostEqual(FIXTURE["predictions"]["majority_game_success_15"], 0.6536, places=4)
        start = program(MAJORITY)
        wins = sum(run_game.play(start(), "weighted-vote").won for _ in range(40))
        self.assertGreaterEqual(wins, 11)
        self.assertLessEqual(wins, 39)

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "weighted-vote: 1/1 wins"), ("starters", "weighted-vote: 0/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "weighted_vote.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
