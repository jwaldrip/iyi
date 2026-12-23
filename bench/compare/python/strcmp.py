# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
import sys

def make_string(group, variant, seed):
    length = group % 48 + 1
    changed = (group + seed) % length
    chars = []
    i = 0
    while i < length:
        byte = (group + i + seed) % 26 + 65
        if variant >= 2 and i == changed:
            byte = 90
        chars.append(chr(byte))
        i += 1
    return ''.join(chars)

def run(seed):
    strings = []
    i = 0
    while i < 4096:
        strings.append(make_string(i // 4, i % 4, seed))
        i += 1
    total = 0
    passes = 0
    while passes < 10_000:
        i = 0
        while i < len(strings):
            offset = 1
            while offset <= 8:
                if strings[i] == strings[(i + offset) & 4095]: total += 1
                offset += 1
            i += 1
        passes += 1
    return total

print(f'result={run(len(sys.argv))}')
