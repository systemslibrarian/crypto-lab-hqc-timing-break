def recover(oracle) -> list[int]:
    info = oracle.info()
    bits = info["bits"]                   # 32 secret bits
    per_bit = info["positions_per_bit"]   # each bit is copied to 45 positions
    rounds = info["round_budget"]         # 15 rounds: 15 reads of every position

    # One number for each of the 1,440 positions: how many of the 15 reads were cache hits.
    counts = oracle.probe_optimized(rounds)

    # The 45 counts of secret bit 0 are counts[0:45], those of bit 1 are counts[45:90], and so on.
    print("bit 0:", counts[0:per_bit])
    print("bit 1:", counts[per_bit:2 * per_bit])

    # TODO: turn the 45 counts of each bit into your answer for that bit.
    # Return a list of 32 numbers, each 0 or 1, with bit 0 first.
    # For now this answers 0 for every bit, which wins only when the whole secret is 0.
    return [0] * bits
