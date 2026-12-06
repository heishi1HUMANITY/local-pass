from collections import Counter
from itertools import combinations, product
from math import log2

def space(sizes, required, length):
    total = 0
    for k in range(len(required) + 1):
        for excluded in combinations(required, k):
            alphabet = sum(sizes) - sum(sizes[i] for i in excluded)
            total += (-1)**k * alphabet**length
    return total

# Count raw preimages of every index for every permitted alphabet size.
for n in range(1, 95):
    preimages = Counter(b % n for b in range(256) if b < 256 - 256 % n)
    assert preimages == {i: 256 // n for i in range(n)}

# Compare the production counting formula to direct enumeration, including
# missing classes, strict subsets, impossible requirements and zero length.
classes = (0, 0, 1, 2, 3)
policies = 0
for mask in range(1, 1 << len(classes)):
    alphabet = [c for i, c in enumerate(classes) if mask & (1 << i)]
    sizes = [alphabet.count(i) for i in range(4)]
    for length in range(5):
        coverage = Counter(frozenset(word) for word in product(alphabet, repeat=length))
        for reqmask in range(16):
            required = tuple(i for i in range(4) if reqmask & (1 << i))
            expected = sum(count for seen, count in coverage.items() if seen.issuperset(required))
            assert space(sizes, required, length) == expected
            policies += 1

# Vectors to share with TypeScript and Kotlin (byte.toInt() and 0xff).
vectors = [(0, 0), (127, 33), (128, 34), (187, 93), (188, None), (255, None)]
for byte, expected in vectors:
    kotlin_signed = byte if byte < 128 else byte - 256
    unsigned = kotlin_signed & 255
    assert unsigned == byte
    assert (unsigned % 94 if unsigned < 188 else None) == expected

groups = (set(range(65, 91)), set(range(97, 123)), set(range(48, 58)),
          set(range(33, 48)) | set(range(58, 65)) | set(range(91, 97)) | set(range(123, 127)))
assert tuple(map(len, groups)) == (26, 26, 10, 32)
assert set.union(*groups) == set(range(33, 127))
assert space([26, 0, 10, 0], (), 32) == 36**32
floor = 1 << 128
assert space([16], (), 32) == floor
assert space([10], (), 38) < floor <= space([10], (), 39)
assert space([15, 1], (1,), 32) < floor == space([15, 1], (), 32)
default = space([26, 26, 10, 32], range(4), 24)
assert default >= floor
print(f"{policies} reduced policies, 94 byte maps, default {log2(default):.4f} bits")
