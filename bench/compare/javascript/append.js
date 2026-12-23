// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function run(n) {
  const items = [];
  for (let i = 0; i < n; i++) items.push(i);
  let sum = 0;
  for (let index = 0; index < items.length; index++) sum += items[index];
  return sum;
}
console.log(`result=${run(64_000_000)}`);
