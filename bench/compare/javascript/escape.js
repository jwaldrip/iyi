// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
class Point {
  constructor(x, y) { this.x = x; this.y = y; }
  sum() { return BigInt.asUintN(64, this.x + this.y); }
}
function run(count) {
  let total = 0n;
  for (let index = 0n; index < count; index++) {
    const point = new Point(index, index + 1n);
    total ^= BigInt.asUintN(64, point.sum() * 0x9E3779B97F4A7C15n);
  }
  return total;
}
console.log(`result=${run(40_000_000n)}`);
