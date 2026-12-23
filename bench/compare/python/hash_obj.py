# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
import sys

class HashNode:
    def __init__(self, value):
        self.value = value

def run(seed):
    keys, missing, table = [], [], {}
    i = 0
    while i < 200_000:
        node = HashNode(i + seed)
        keys.append(node)
        table[node] = i
        i += 1
    i = 0
    while i < 50_000:
        missing.append(HashNode(i + seed))
        i += 1
    total = 0
    passes = 0
    while passes < 240:
        i = 0
        while i < len(keys):
            total += table[keys[i]]
            i += 1
        i = 0
        while i < len(missing):
            if missing[i] in table:
                total += 1
            i += 1
        passes += 1
    return total

print(f'result={run(len(sys.argv))}')
