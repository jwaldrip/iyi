# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
import sys

def make_class(value):
    def method(self):
        return value
    return type(f'Dispatch{value:02}', (), {'value': method})

classes = [make_class(i) for i in range(24)]

def run(seed):
    entries = []
    state = seed
    index = 0
    while index < 4096:
        state = (state * 1664525 + 1013904223) & 0xffffffff
        entries.append(classes[(state >> 16) % 24]())
        index += 1
    total = 0
    passes = 0
    while passes < 90_000:
        index = 0
        while index < len(entries):
            total += entries[index].value()
            index += 1
        passes += 1
    return total

print(f'result={run(len(sys.argv))}')
