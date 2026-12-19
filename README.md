# vaultline

A concurrent, deduplicating backup engine in Go, with integrity scrubbing and ransomware detection.

vaultline backs up a directory tree into a content-addressed repository. Each snapshot is a full, independently restorable image, but a backup only stores chunks that changed since the last one ("incremental forever"). Every byte is hash-verified when it is restored. When an attack encrypts your files, `vaultline scan` flags the snapshot where it happened and gives you the last clean recovery point.

Standard library only, no dependencies. All tests pass under `-race`.

```
$ ./scripts/demo.sh
== 3. ransomware encrypts 70% of files, renames them, drops a note
  !! RANSOMWARE ALERT: ransom note detected (1 file(s)); 140 files look encrypted
== 4. find the last clean recovery point
  [ok   ] 20261218T203832.748Z-006fca  clean: 0 modified, 200 added, 0 deleted
  [ok   ] 20261218T203833.054Z-0ceb75  clean: 1 modified, 0 added, 0 deleted
  [ALERT] 20261218T203833.103Z-237c21  ransom note detected (1 file(s)); 140 files look encrypted
  => last clean recovery point: 20261218T203833.054Z-0ceb75
== 5. scrub the repository, then restore the clean snapshot
checked 1087 chunks across 3 snapshots: 1087 ok, 0 missing, 0 corrupt
restored 200 files (40.0 MiB) in 0.25s, all hashes verified
```

## Features

| | |
|---|---|
| **Concurrent pipeline** | walker → file workers → chunk workers → store. Stages are linked by bounded channels, a weighted semaphore caps the bytes in flight, and the first error cancels everything through `context` |
| **Content-defined chunking** | FastCDC with a gear rolling hash and normalized chunking. Inserting bytes into a file changes about 1 chunk, not every chunk after the edit (99.8% of chunks survive, see tests) |
| **Global deduplication** | SHA-256 content addressing. A single-flight write path means 64 goroutines storing the same chunk at once produce exactly 1 write |
| **Incremental forever** | files whose size, mtime and mode are unchanged are not read again. An unchanged 256 MiB tree re-backs up in 7 ms |
| **Immutable storage** | chunks and manifests are written to temp files, renamed atomically, then set read-only. Compression is skipped for data that won't shrink |
| **End-to-end integrity** | each chunk is re-hashed on read, and each whole file is checked against its backup-time SHA-256 before it is renamed into place. Corruption fails loudly instead of being restored silently |
| **Scrub** | `verify` re-reads every referenced chunk in parallel and maps damage back to the snapshots and files it affects |
| **Ransomware detection** | per-file Shannon entropy is compared against the same file's baseline in the parent snapshot, plus checks for ransom notes and ransomware file extensions. Photos and archives that are already high-entropy don't raise false alarms |
| **Garbage collection** | mark and sweep under an exclusive repository lock, so GC can never delete a chunk that a running backup is about to reference. Locks left by dead processes are detected and broken |
| **Safe restore** | manifests are treated as untrusted input, so `../` path traversal is rejected |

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

`go run ./cmd/vbench` on 256 MiB in 400 files (80% text, 20% incompressible media), 2-vCPU cloud VM:

| file workers | chunk workers | time | throughput | stored on disk |
|---|---|---|---|---|
| 1 | 1 | 2.77s | 92 MiB/s | 108 MiB (2.4x smaller) |
| 2 | 2 | 1.78s | 144 MiB/s | 108 MiB (2.4x smaller) |
| 4 | 4 | 1.73s | 148 MiB/s | 108 MiB (2.4x smaller) |
| 8 | 8 | 1.69s | 151 MiB/s | 108 MiB (2.4x smaller) |

- Throughput scales 1.6x from 1 to 2 workers, then levels off once both cores are busy.
- Incremental backup, nothing changed: **7 ms**, all 400 files reused.
- Incremental backup, 20 files edited: read 12.8 MiB, stored **0.5 MiB** new (20 chunks).
- Restore: 124 MiB/s with every file hash-verified.

## Tests

```bash
go test -race ./...
```

- the chunker reassembles its input exactly, respects size bounds, is deterministic, and keeps 99.8% of chunks after an insertion
- 64 concurrent `Put`s of one chunk produce 1 write and 63 dedup hits
- backup → restore produces a byte-identical tree, with modes and empty files preserved
- incremental: an unchanged tree reads 0 bytes, a mid-file insertion writes 1 chunk, and an identical copy of a file writes 0 chunks
- a flipped bit on disk is found by `verify`, and `restore` refuses the corrupted data
- `forget` + `gc` reclaims space without breaking live snapshots
- a cancelled backup saves no snapshot and releases its lock, and the writer lock is exclusive
- path traversal in a manifest is rejected
- ransomware detection: no false positive on normal edits or a replaced photo; detects encrypt+rename+note; detects stealthy in-place encryption from entropy alone; the restored clean snapshot matches the pre-attack data

## Possible next steps

- Encryption at rest (AES-GCM per chunk, convergent keys for dedup)
- Remote object-store backend (S3-compatible) behind a `ChunkStore` interface
- Distributed workers: shard file jobs across nodes with a coordinator
- Reference-counted or generational GC to avoid a stop-the-world lock
