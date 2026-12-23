// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
class Node {
  constructor(left, right) { this.left = left; this.right = right; }
  check() {
    if (this.left === null || this.right === null) return 1;
    return 1 + this.left.check() + this.right.check();
  }
}
function make(depth) {
  if (depth === 0) return new Node(null, null);
  return new Node(make(depth - 1), make(depth - 1));
}
function run() {
  const max_depth = 16;
  let total = make(max_depth + 1).check();
  const long_lived = make(max_depth);
  for (let depth = 4; depth <= max_depth; depth += 2) {
    const iterations = 1 << (max_depth - depth + 4);
    for (let i = 0; i < iterations; i++) total += make(depth).check();
  }
  return total + long_lived.check();
}
console.log(`result=${run()}`);
