# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
import sys

def run(seed):
    source = bytearray(256)
    target = bytearray(256)
    i = 0
    while i < 256:
        source[i] = i & 255
        i += 1
    total = 0
    i = 0
    while i < 6_000_000:
        index = (i + seed) & 255
        source[index] = i & 255
        target[:] = source
        total += target[index]
        i += 1
    return total

print(f'result={run(len(sys.argv))}')
