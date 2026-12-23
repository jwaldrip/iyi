// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function makeClass(value) { return class { value() { return value; } }; }
const classes = Array.from({length: 24}, (_, i) => makeClass(i));
function run(seed) {
  const entries = [];
  let state = seed;
  for (let index = 0; index < 4096; index++) {
    state = (state * 1664525 + 1013904223) >>> 0;
    entries.push(new classes[(state >>> 16) % 24]());
  }
  let sum = 0;
  for (let pass = 0; pass < 90_000; pass++) {
    for (let index = 0; index < entries.length; index++) sum += entries[index].value();
  }
  return sum;
}
console.log(`result=${run(process.argv.length - 1)}`);
