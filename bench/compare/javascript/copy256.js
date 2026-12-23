// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function run(seed) {
  const source = new Uint8Array(256), target = new Uint8Array(256);
  for (let i = 0; i < 256; i++) source[i] = i & 255;
  let sum = 0;
  for (let i = 0; i < 6_000_000; i++) {
    const index = (i + seed) & 255;
    source[index] = i & 255;
    target.set(source);
    sum += target[index];
  }
  return sum;
}
console.log(`result=${run(process.argv.length - 1)}`);
