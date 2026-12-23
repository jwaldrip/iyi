# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
def run(n):
    counts = {}
    i = 0
    while i < n:
        counts[i] = i
        i += 1
    total = 0
    key = 0
    while key < n:
        total += counts[key]
        key += 1
    return total

print(f'result={run(3_000_000)}')
