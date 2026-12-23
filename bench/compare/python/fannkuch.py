# Python: integers are arbitrary precision; indexing is bounds checked but negative indices are valid; unsigned operations are explicitly masked.
def fannkuch(n):
    perm = [0] * n
    perm1 = list(range(n))
    count = [0] * n
    max_flips = perm_count = checksum = 0
    r = n
    while True:
        while r != 1:
            count[r - 1] = r
            r -= 1
        i = 0
        while i < n:
            perm[i] = perm1[i]
            i += 1
        flips = 0
        k = perm[0]
        while k != 0:
            k2 = (k + 1) // 2
            i = 0
            while i < k2:
                perm[i], perm[k - i] = perm[k - i], perm[i]
                i += 1
            flips += 1
            k = perm[0]
        if flips > max_flips: max_flips = flips
        checksum += flips if perm_count % 2 == 0 else -flips
        while True:
            if r == n:
                return f'{checksum}:{max_flips}'
            perm0 = perm1[0]
            i = 0
            while i < r:
                j = i + 1
                perm1[i] = perm1[j]
                i = j
            perm1[r] = perm0
            count[r] -= 1
            if count[r] > 0: break
            r += 1
        perm_count += 1

print(f'result={fannkuch(10)}')
