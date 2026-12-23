# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
def run():
    total = 0
    i = 0
    while i < 300_000_000:
        total += i % 7
        i += 1
    return total

print(f'result={run()}')
