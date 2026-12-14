# ts_bitset

Provides [`Bitset256`], a compact, efficient, non-allocating 256-entry
bitset implementation supporting bitwise operations, iteration over set
bits, and rank calculation, along with optional dynamically-growable
(`dynbitset`) and sparse 256-element array (`array256`) modules.

Based on the package of the same name in golang: [bart].

[bart]: <https://github.com/gaissmai/bart/blob/main/internal/bitset/bitset256.go>
