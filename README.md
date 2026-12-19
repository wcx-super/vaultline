# vaultline

A concurrent, deduplicating backup engine in Go, with integrity scrubbing and ransomware detection.

> **Platform: Linux only.** vaultline is developed, tested and benchmarked on Linux. Windows and macOS are not supported. On Windows the code compiles and the tests pass, but the one-file-per-chunk store runs about **10x slower** because NTFS metadata operations (create, rename, chmod) dominate, and locks left by crashed processes are not detected. macOS has not been tested. See [Why Linux only](#why-linux-only).

vaultline backs up a directory tree into a content-addressed repository. Each snapshot is a full, independently restorable image, but a backup only stores chunks that changed since the last one ("incremental forever"). Every byte is hash-verified when it is restored. When an attack encrypts your files, `vaultline scan` flags the snapshot where it happened and gives you the last clean recovery point.

Standard library only, no dependencies. All tests pass under `-race`.

```
$ ./scripts/demo.sh
== 3. ransomware encrypts 70% of files, renames them, drops a note
  !! RANSOMWARE ALERT: ransom note detected (1 file(s)); 140 files look encrypted
== 4. find the last clean recovery point
  [ok   ] 20261219T032317.162Z-2c31c1  clean: 0 modified, 200 added, 0 deleted
  [ok   ] 20261219T032317.225Z-e7f7af  clean: 1 modified, 0 added, 0 deleted
  [ALERT] 20261219T032317.278Z-7fc6e0  ransom note detected (1 file(s)); 140 files look encrypted
  => last clean recovery point: 20261219T032317.225Z-e7f7af
== 5. scrub the repository, then restore the clean snapshot
checked 1093 chunks across 3 snapshots: 1093 ok, 0 missing, 0 corrupt
restored 200 files (40.0 MiB) in 0.05s, all hashes verified
```

## Highlights

- **1.5 GB/s backup throughput** with 16 workers, **5.7x** faster than one worker (256 MiB, 16-core Linux)
- **Incremental backups in 2 ms** for an unchanged 400-file tree; editing 5% of files stores **96% less** data than it reads
- **99.8%** of chunks survive a mid-file insertion (content-defined chunking)
- **Ransomware detection: 11 of 13 attack scenarios caught**, with the correct recovery point every time, on real encrypted files
- **52 tests + 31 subtests**, **87.5%** statement coverage of the core packages, clean under `-race`

## Features

| | |
|---|---|
| **Concurrent pipeline** | walker → file workers → chunk workers → store. Stages are linked by bounded channels, a weighted semaphore caps the bytes in flight, and the first error cancels everything through `context` |
| **Content-defined chunking** | FastCDC with a gear rolling hash and normalized chunking. Inserting bytes into a file changes about 1 chunk, not every chunk after the edit |
| **Global deduplication** | SHA-256 content addressing. A single-flight write path means 64 goroutines storing the same chunk at once produce exactly 1 write |
| **Incremental forever** | files whose size, mtime and mode are unchanged are not read again |
| **Immutable storage** | chunks and manifests are written to temp files, renamed atomically, then set read-only. Compression is skipped for data that won't shrink |
| **End-to-end integrity** | each chunk is re-hashed on read, and each whole file is checked against its backup-time SHA-256 before it is renamed into place. Corruption fails loudly instead of being restored silently |
| **Scrub** | `verify` re-reads every referenced chunk in parallel and maps damage back to the snapshots and files it affects |
| **Ransomware detection** | see [below](#ransomware-detection) |
| **Garbage collection** | mark and sweep under an exclusive repository lock, so GC can never delete a chunk that a running backup is about to reference. Locks left by dead processes are detected and broken |
| **Safe restore** | manifests are treated as untrusted input, so `../` path traversal is rejected |

## Ransomware detection

Every backup records each file's Shannon entropy (bits per byte: text ≈ 4–5, encrypted data ≈ 8). `scan` (and `backup`, right after it finishes) compares consecutive snapshots of the same source and looks for:

| Signal | What it catches |
|---|---|
| **Entropy jump on the same path** | a document whose entropy goes from ≤ 7.0 to ≥ 7.5 was encrypted in place. Each file is compared with its own baseline, so photos and archives that were already high-entropy don't raise false alarms |
| **Encrypted copy under a new name** | the original is deleted and an encrypted file appears elsewhere. New high-entropy files are paired with deleted low-entropy files in three layers: (1) **name**: `doc.txt` → `doc.txt.x7k2q`; (2) **size**: same size or at most 4 KiB larger, so fully random names are still caught; (3) **volume**: if nothing pairs (random name *and* random padding), ≥ 5 low-entropy files disappearing while about as many high-entropy files with never-seen extensions appear |
| **Slow attacks** | suspicious files are summed over the last 7 backups, so an attacker encrypting 1–2 files per backup is flagged once the total reaches 5. Earlier snapshots in the window that already had suspicious files are marked as the start of the attack, and the recovery point moves to before them |
| **Ransom notes** | a known note name (`README_DECRYPT`, `HOW_TO_DECRYPT`, `Restore-My-Files`, ...) in a text format (`.txt`, `.html`, `.hta`, ...) and at most 64 KiB, so papers like `ransomware_survey.pdf` don't match |

A snapshot alerts on a ransom note, on ≥ 3 suspicious files that make up ≥ 50% of the changed files, on the volume rule, or on the cumulative window.

### Evaluation

`go run ./cmd/vdetect` runs 22 end-to-end scenarios on real files (AES-256-CTR encryption, real renames and deletions, full backup → scan). Results are identical across random seeds and tree sizes:

| | Result |
|---|---|
| Attacks detected | **11 / 13** |
| Recovery point correct when detected | **11 / 11** |
| Normal activity without false alarm | **7 / 9** |

Caught: in-place encryption with and without notes or renames, `.locked` renames, random names with equal size, a footer, or random padding, slow attacks (2/backup and 1/backup), a note dropped before encryption starts, 90% intermittent encryption, and 5 encrypted files hidden among 10 normal edits.

Known misses and false alarms are listed under [Limitations](#limitations).

## Architecture

```
                     bounded chan            bounded chan
 ┌────────┐  files  ┌──────────────┐ chunks ┌───────────────┐   ┌──────────────────┐
 │ walker │ ──────▶ │ N file       │ ─────▶ │ M chunk       │──▶│ chunk store      │
 └────────┘         │ workers      │        │ workers       │   │ (sharded index,  │
                    │ read, FastCDC│        │ flate, atomic │   │  single-flight,  │
                    │ SHA-256,     │        │ write         │   │  immutable files)│
                    │ entropy      │        └───────────────┘   └──────────────────┘
                    └──────┬───────┘   ▲ weighted semaphore: ≤64 MiB in flight
                           │ entries
                    ┌──────▼───────┐
                    │  collector   │──▶ snapshot manifest (JSON, atomic, read-only)
                    └──────────────┘
```

Some design choices:

- **Two worker pools.** Reading, chunking and hashing are bound by I/O and SHA. Compression and writing are bound by CPU and disk. Sizing the pools separately keeps one slow stage from starving the other.
- **IDs are computed in the file worker**, so a file's chunk list is built in order and needs no reassembly. Only compression and writing fan out. A file is recorded only after all of its chunks are stored.
- **The index is striped across 256 locks**, keyed by the first hash byte. Disk I/O always happens outside the lock, and concurrent writers of the same chunk wait on a single in-flight write.
- **Shutdown never deadlocks.** After a failure, workers keep draining their channels instead of exiting, so every `WaitGroup` and semaphore slot is always released.

## Repository layout

```
repo/
  chunks/ab/cdef0123...    # 1-byte encoding header + raw or deflate data, mode 0444
  snapshots/<id>.json      # manifest: files → ordered chunk IDs, sha256, entropy
  lock                     # writer lock (PID)
```

## Usage

Requires Linux and Go 1.24+.

```bash
go build -o vaultline ./cmd/vaultline

vaultline backup    -repo /backups -src ~/work           # first run is full, later runs are incremental
vaultline snapshots -repo /backups
vaultline scan      -repo /backups                       # ransomware check, prints last clean point
vaultline restore   -repo /backups -snap <ID> -dst /tmp/restore [-prefix dept03/]
vaultline verify    -repo /backups                       # integrity scrub
vaultline forget    -repo /backups -snap <ID> && vaultline gc -repo /backups
```

## Benchmarks

Ubuntu 24.04 (WSL2, ext4), Intel Core Ultra 9 285H (16 cores), NVMe SSD, Go 1.27.4. Synthetic data: 80% text, 20% incompressible "photos". Medians of 3 runs. The source tree is freshly generated and sits in the page cache, so these numbers measure chunking, hashing, compression and writing, not cold disk reads.

`go run ./cmd/vbench -workers 1,2,4,8,16` on 256 MiB in 400 files:

| file workers | chunk workers | time | throughput |
|---|---|---|---|
| 1 | 1 | 0.97 s | 263 MiB/s |
| 2 | 2 | 0.48 s | 534 MiB/s |
| 4 | 4 | 0.27 s | 936 MiB/s |
| 8 | 8 | 0.19 s | 1337 MiB/s |
| 16 | 16 | 0.17 s | **1508 MiB/s** |

| | 256 MiB / 400 files | 1 GiB / 2000 files |
|---|---|---|
| Backup, 16 workers | 1508 MiB/s | 1655 MiB/s (6.5x vs 1 worker) |
| Incremental, nothing changed | **2 ms**, all files reused | 7 ms |
| Incremental, 5% of files edited mid-file | 8 ms: read 12.8 MiB, stored **0.48 MiB** | 29 ms: read 51.2 MiB, stored 2.62 MiB |
| Restore, every file hash-verified | 1090 MiB/s | 1506 MiB/s |

Many small files (20,000 × 8 KiB) are the weak spot: 174 MiB/s backup and 221 MiB/s restore with 16 workers, because every file and chunk is its own filesystem object.

**Where the time goes** (CPU profile, 16 workers): compression 28%, the rest of the chunk store (create, write, rename) about 35%, SHA-256 8%, chunking 6%. The work is CPU-bound, which is why it scales with cores.

Full results, raw outputs and the Windows comparison (in Chinese): [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

## Why Linux only

The same code on the same machine:

| | Linux (ext4) | Windows (NTFS) |
|---|---|---|
| Backup, 1 → 16 workers | 263 → 1508 MiB/s | 55 → 125 MiB/s (peaks at 134 with 8) |
| Restore | 1090 MiB/s | 462 MiB/s |
| 20,000 small files | 174 MiB/s | 12 MiB/s |
| `os.Rename` + `os.Chmod` share of CPU profile | ~2% | **~50%** |

Each chunk is written as its own file: create temp, write, close, chmod, rename. On ext4 these are cheap and the pipeline is CPU-bound. On NTFS the metadata operations dominate, so adding workers stops helping after 4. In addition, stale-lock detection uses `kill(pid, 0)`, which has no Windows equivalent here, so a lock left by a crashed process must be removed by hand. A pack-file store (many chunks per file, as in restic) would remove most of the per-chunk overhead; see [next steps](#possible-next-steps).

## Tests

```bash
go test -race ./...          # needs gcc for the race detector
go run ./cmd/vdetect         # detection evaluation, 22 scenarios
```

- the chunker reassembles its input exactly, respects size bounds, is deterministic, and keeps 99.8% of chunks after an insertion
- 64 concurrent `Put`s of one chunk produce 1 write and 63 dedup hits
- backup → restore produces a byte-identical tree, with modes, read-only files and empty files preserved
- incremental: an unchanged tree reads 0 bytes, a mid-file insertion writes 1 chunk, and an identical copy of a file writes 0 chunks
- a flipped bit on disk is found by `verify`, and `restore` refuses the corrupted data
- `forget` + `gc` reclaims space without breaking live snapshots
- a cancelled backup saves no snapshot and releases its lock, and the writer lock is exclusive
- path traversal in a manifest is rejected
- detection: every rule and threshold boundary, the three pairing layers (including the size-slack boundary and one-to-one matching), the cumulative window and recovery-point placement, ransom-note recognition, and false-positive checks for edits, photos, imports, deletions, moves and downloads

## Limitations

- **Intermittent encryption.** Entropy is computed per file, so encrypting only the first 50% or 10% of each file keeps the average below the threshold (missed in the evaluation). LockBit and BlackCat do this.
- **Compressed files look encrypted.** Gzipping documents in place (`doc.txt` → `doc.txt.gz`) or deleting documents while downloading a batch of `.zip` files raises a false alarm: both compressed and encrypted data have entropy near 8.
- **Detection only sees snapshots.** A careful attacker that randomizes names and sizes and changes very few files per backup can stay below every threshold for a while.
- **Empty directories are not restored**: only files are recorded.
- **No encryption at rest** and **local repositories only**.

## Possible next steps

- Pack-file chunk store to cut per-chunk filesystem overhead (Windows, small files)
- Entropy per 4 KiB window to catch intermittent encryption
- File-format magic bytes (`%PDF`, `PK`, `1F 8B`, ...) to tell compressed files from encrypted ones, and to catch encrypted photos and archives
- Chunk-reuse ratio as a signal: a normal edit changes 1–2 chunks, encryption changes all of them
- Encryption at rest (AES-GCM per chunk, convergent keys for dedup)
- Remote object-store backend (S3-compatible) behind a `ChunkStore` interface
