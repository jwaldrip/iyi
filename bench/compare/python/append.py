# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
def run(n):
    items = []
    i = 0
    while i < n:
        items.append(i)
        i += 1
    total = 0
    index = 0
    while index < len(items):
        total += items[index]
        index += 1
    return total

print(f'result={run(64_000_000)}')
