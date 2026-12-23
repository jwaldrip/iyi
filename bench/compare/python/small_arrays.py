# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
import sys

def run(seed):
    total = 0
    i = 0
    while i < 10_000_000:
        items = []
        j = 0
        while j < 6:
            items.append((i + j + seed) & 255)
            j += 1
        j = 0
        while j < len(items):
            total += items[j]
            j += 1
        i += 1
    return total

print(f'result={run(len(sys.argv))}')
