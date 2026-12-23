// JavaScript: Number arithmetic is floating-point and arrays return undefined out of bounds; BigInt.asUintN explicitly wraps unsigned operations.
function fannkuch(n) {
  const perm = Array(n).fill(0), perm1 = Array.from({length: n}, (_, i) => i), count = Array(n).fill(0);
  let maxFlips = 0, permCount = 0, checksum = 0, r = n;
  while (true) {
    while (r !== 1) { count[r - 1] = r; r--; }
    for (let i = 0; i < n; i++) perm[i] = perm1[i];
    let flips = 0, k = perm[0];
    while (k !== 0) {
      const k2 = Math.floor((k + 1) / 2);
      for (let i = 0; i < k2; i++) { const t = perm[i]; perm[i] = perm[k - i]; perm[k - i] = t; }
      flips++; k = perm[0];
    }
    if (flips > maxFlips) maxFlips = flips;
    checksum += permCount % 2 === 0 ? flips : -flips;
    while (true) {
      if (r === n) return `${checksum}:${maxFlips}`;
      const perm0 = perm1[0];
      for (let i = 0; i < r; i++) perm1[i] = perm1[i + 1];
      perm1[r] = perm0;
      count[r]--;
      if (count[r] > 0) break;
      r++;
    }
    permCount++;
  }
}
console.log(`result=${fannkuch(10)}`);
