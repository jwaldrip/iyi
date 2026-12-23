// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function run(n) {
  const counts = new Map();
  for (let i = 0; i < n; i++) counts.set(i, i);
  let sum = 0;
  for (let key = 0; key < n; key++) sum += counts.get(key);
  return sum;
}
console.log(`result=${run(3_000_000)}`);
