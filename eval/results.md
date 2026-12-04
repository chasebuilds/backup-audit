# Eval results

Synthetic data only: a generated fake office tree (420 files, about 10 MB per seed, random bytes and
word-salad text), faults injected by `backup_audit.generate`. These numbers show the checks do what
they claim on known faults; they are not a measurement of real-world backup failure rates.

Seeds 11, 22, 33, 20 faults of each type per seed. Python 3.14.3 on Windows. Reproduce with `py -3.14 eval/run_eval.py`.

## Detection by fault type

"Exact" means the fault was reported under the right kind (for example a bit flip as
`silent_corruption`); "any" means the path was reported at all.

| Fault | Injected | Exact | Exact rate | Any rate |
|---|---:|---:|---:|---:|
| tree: bit_flip | 60 | 60 | 100% | 100% |
| tree: truncation | 60 | 60 | 100% | 100% |
| tree: missing | 60 | 60 | 100% | 100% |
| tree: extra | 60 | 60 | 100% | 100% |
| tree --fast: bit_flip | 60 | 0 | 0% | 0% |
| tree --fast: truncation | 60 | 60 | 100% | 100% |
| tree --fast: missing | 60 | 60 | 100% | 100% |
| tree --fast: extra | 60 | 60 | 100% | 100% |
| zip: bit_flip | 60 | 60 | 100% | 100% |
| zip: truncation | 60 | 60 | 100% | 100% |
| zip: missing | 60 | 60 | 100% | 100% |
| zip: extra | 60 | 60 | 100% | 100% |
| tar.xz: bit_flip | 60 | 60 | 100% | 100% |
| tar.xz: truncation | 60 | 60 | 100% | 100% |
| tar.xz: missing | 60 | 60 | 100% | 100% |
| tar.xz: extra | 60 | 60 | 100% | 100% |
| tar member: bit_flip | 60 | 60 | 100% | 100% |
| unicode NFC/NFD twin (disk) | 60 | 60 | 100% | 100% |
| case collision pair (zip) | 60 | 60 | 100% | 100% |
| zip-slip / absolute member (zip) | 72 | 72 | 100% | 100% |
| traversal / escaping link (tar) | 60 | 60 | 100% | 100% |

`tree --fast` compares size and mtime only. It misses every same-size, same-mtime bit flip,
which is why the default mode hashes every byte.

## False positives

| Check | Unexpected findings |
|---|---:|
| tree | 0 |
| tree_fast | 0 |
| zip | 0 |
| tar.gz | 0 |
| faulty_tree_other_paths | 0 |
| faulty_zip_other_paths | 0 |
| faulty_tarxz_other_paths | 0 |
| plain_tar_other_paths | 0 |
| evil_zip_safe_members_flagged | 0 |
| evil_tar_safe_members_flagged | 0 |

## Throughput (median MB/s)

| Measurement | MB/s |
|---|---:|
| manifest_first_pass | 7.0 |
| manifest_repeat | 65.4 |
| verify_tar_gz | 181.9 |
| hash_32mb_file | 1098.6 |

- `manifest_first_pass`: the first scan of 420 freshly written small files. On the Windows test
  machine this is dominated by per-file open cost (most likely real-time antivirus inspecting each
  new file on first open), not by SHA-256. Skipping the hash entirely took about 5 ms for the tree.
- `manifest_repeat`: the same tree scanned again right after.
- `verify_tar_gz`: streaming every member of a gzip tar through SHA-256.
- `hash_32mb_file`: one large file, the upper bound for hashing speed.

Files were just written, so the OS page cache is warm: these are hashing and parsing speeds,
not disk speeds. Expect lower numbers on spinning disks and network shares.
