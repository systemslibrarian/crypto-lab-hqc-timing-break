import math


def weight(hits: int, rounds: int) -> float:
    """How strongly one position says "1": the log odds log(p / (1 - p)), as in the lab.

    p is the share of reads that were hits. It is kept between 0.001 and 0.999, so a position
    that read all hits or no hits gets a weight of +6.9 or -6.9 and not an endless one.
    """
    p = min(max(hits / rounds, 0.001), 0.999)
    return math.log(p / (1 - p))


def recover(oracle) -> list[int]:
    info = oracle.info()
    bits, per_bit, rounds = info["bits"], info["positions_per_bit"], info["round_budget"]

    # Spend every round on the optimized binary: only there does a hit depend on the bit.
    counts = oracle.probe_optimized(rounds)

    answer = []
    for bit in range(bits):
        mine = counts[bit * per_bit:(bit + 1) * per_bit]
        # A busy line reads close to half hits. Its weight is close to 0, so it hardly votes.
        # A quiet line reads 15 hits or none. Its weight is +6.9 or -6.9, and it decides.
        score = sum(weight(hits, rounds) for hits in mine)
        answer.append(1 if score > 0 else 0)
    return answer
