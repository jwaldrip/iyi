// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function bit(row, value) {
  return (row[Math.floor(value / 64)] & (1n << BigInt(value & 63))) !== 0n;
}
function run(seed) {
  const rows = [];
  let state = BigInt(seed);
  for (let r = 0; r < 512; r++) {
    const row = [];
    for (let word = 0; word < 64; word++) {
      state = BigInt.asUintN(64, state * 6364136223846793005n + 1442695040888963407n);
      row.push(state);
    }
    rows.push(row);
  }
  let sum = 0;
  for (let pass = 0; pass < 20; pass++) {
    for (let r = 0; r < rows.length; r++) {
      const row = rows[r];
      for (let value = 0; value < 4096; value++) {
        if (bit(row, value)) sum++;
        if (bit(row, (value + 17) & 4095)) sum++;
        if (bit(row, (value + 257) & 4095)) sum++;
      }
    }
  }
  return sum;
}
console.log(`result=${run(process.argv.length - 1)}`);
