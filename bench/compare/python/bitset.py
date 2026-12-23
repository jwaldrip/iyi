# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
import sys

def bit(row, value):
    return (row[value // 64] & (1 << (value & 63))) != 0

def run(seed):
    rows = []
    state = seed
    r = 0
    while r < 512:
        row = []
        word = 0
        while word < 64:
            state = (state * 6364136223846793005 + 1442695040888963407) & 0xffffffffffffffff
            row.append(state)
            word += 1
        rows.append(row)
        r += 1
    total = 0
    passes = 0
    while passes < 20:
        r = 0
        while r < len(rows):
            row = rows[r]
            value = 0
            while value < 4096:
                if bit(row, value): total += 1
                if bit(row, (value + 17) & 4095): total += 1
                if bit(row, (value + 257) & 4095): total += 1
                value += 1
            r += 1
        passes += 1
    return total

print(f'result={run(len(sys.argv))}')
