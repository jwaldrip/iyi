// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
class HashNode { constructor(value) { this.value = value; } }
function run(seed) {
  const keys = [], missing = [], table = new Map();
  for (let i = 0; i < 200_000; i++) {
    const node = new HashNode(i + seed);
    keys.push(node);
    table.set(node, i);
  }
  for (let i = 0; i < 50_000; i++) missing.push(new HashNode(i + seed));
  let sum = 0;
  for (let pass = 0; pass < 240; pass++) {
    for (let i = 0; i < keys.length; i++) sum += table.get(keys[i]);
    for (let i = 0; i < missing.length; i++) if (table.has(missing[i])) sum++;
  }
  return sum;
}
console.log(`result=${run(process.argv.length - 1)}`);
