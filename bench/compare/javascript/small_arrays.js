// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function run(seed) {
  let sum = 0;
  for (let i = 0; i < 10_000_000; i++) {
    const items = [];
    for (let j = 0; j < 6; j++) items.push((i + j + seed) & 255);
    for (let j = 0; j < items.length; j++) sum += items[j];
  }
  return sum;
}
console.log(`result=${run(process.argv.length - 1)}`);
