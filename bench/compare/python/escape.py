# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
class Point:
    def __init__(self, x, y):
        self.x, self.y = x, y
    def sum(self):
        return (self.x + self.y) & 0xffffffffffffffff

def run(count):
    total = 0
    index = 0
    while index < count:
        point = Point(index, index + 1)
        total ^= (point.sum() * 0x9E3779B97F4A7C15) & 0xffffffffffffffff
        index += 1
    return total

print(f'result={run(40_000_000)}')
