// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function makeString(group, variant, seed) {
  const length = group % 48 + 1, changed = (group + seed) % length;
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    let byte = (group + i + seed) % 26 + 65;
    if (variant >= 2 && i === changed) byte = 90;
    bytes[i] = byte;
  }
  return new TextDecoder().decode(bytes);
}
function run(seed) {
  const strings = [];
  for (let i = 0; i < 4096; i++) strings.push(makeString(Math.floor(i / 4), i % 4, seed));
  let sum = 0;
  for (let pass = 0; pass < 10_000; pass++) {
    for (let i = 0; i < strings.length; i++) {
      for (let offset = 1; offset <= 8; offset++) if (strings[i] === strings[(i + offset) & 4095]) sum++;
    }
  }
  return sum;
}
console.log(`result=${run(process.argv.length - 1)}`);
