# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
class Node:
    def __init__(self, left, right):
        self.left = left
        self.right = right
    def check(self):
        if self.left is None or self.right is None:
            return 1
        return 1 + self.left.check() + self.right.check()

def make(depth):
    if depth == 0:
        return Node(None, None)
    return Node(make(depth - 1), make(depth - 1))

def run():
    max_depth = 16
    total = make(max_depth + 1).check()
    long_lived = make(max_depth)
    depth = 4
    while depth <= max_depth:
        iterations = 1 << (max_depth - depth + 4)
        i = 0
        while i < iterations:
            total += make(depth).check()
            i += 1
        depth += 2
    return total + long_lived.check()

print(f'result={run()}')
