# Changelog

All notable changes to meownary are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-10

The first release.

### Added

- **Identify**: names a file's true format from its bytes, independent of its
  name, and reports an `identity.ext_mismatch` finding when the content
  contradicts the extension. An executable behind a document, image, or media
  extension is an `alert`.
- **Probes by family**: executables (PE, ELF, Mach-O), archives and compression
  (ZIP and the JAR, APK, and Office Open XML formats built on it, RAR, 7z, gzip,
  xz, zstd, bzip2, tar), media (MP4, Matroska and WebM, MP3, FLAC, Ogg, WAV,
  AVI), images (JPEG, PNG, GIF, WebP, BMP), documents (PDF, Office Open XML, OLE
  compound files and MSI), and cross-format deception checks. Findings fall into
  the brand, integrity, tamper, deception, bundleware, and junk categories, each
  with a confidence and a severity.
- **Catalog**: detection data in `src/catalog/catalog.ron`, where every entry
  cites a source and strong-confidence entries name their corroborating
  evidence.
- **Deattribute**: `meownary clean <path> --deattribute` and `a` in the view
  write a `.deattributed` copy beside each original with brand labels,
  toolchain stamps and `patched by` credits blanked at the same length, then
  rescan the copy to verify it. ZIP, tar and tar.gz copies are rebuilt with
  their metadata scrubbed. The original is never touched.
- **Deep mode**: `--deep` and `A` also clean PE dialog, message table and PiPL
  plug-in resources, .NET assembly attributes, MISC and embedded PDB debug
  records, ELF debug strings, Mach-O debug stab paths, Macintosh resource forks
  and AppleDouble `._` files, scrub learned PE identities everywhere they
  appear, and leave a Mach-O copy cleanly unsigned. PE imports are checked to
  come through unchanged. Names found but kept, in code, linkage, URLs or
  registry keys, are reported with their own skip reasons.
- **Verification**: deep mode protects every import lookup and address
  table, regular and delay, in RVA and VA form, and a resource fork's
  structure, and fails a copy that edits them. Credit audits read UTF-16 in
  both byte orders. ZIP, tar and tar.gz entries of every format get the same
  plan, checks and audit as a standalone file, and a deep sweep past 500,000
  candidates reports incomplete coverage.
- **Deattribution policies**: `meownary deattribute` takes identity rules from
  `--rules`, verifies copies under `--verify strict` or `--verify protected`,
  and reports coverage and residual matches.
- **Precision CLI**: `inspect`, `inventory`, `hash`, `bytes read`, `find`,
  `strings` and `diff` read files at exact offsets, and `bytes replace`,
  `fill`, `insert`, `delete` and `truncate` edit them in original-input
  coordinates, writing a copy or, with `--in-place`, a journaled edit.
- **Saved plans**: `--plan-out` and `plan --spec` save edits that pin the input
  and expected output by size, BLAKE3 and SHA-256. `apply` and `verify` refuse
  changed inputs, and every copy is staged and verified before it is published.
- **Archive helpers**: `meownary archive` lists, extracts, packs and verifies
  ZIP, TAR and TAR.GZ against a manifest, and reads MSI tables. Traversal,
  links, collisions and runaway expansion are refused.
- **Schemas**: `meownary capabilities` and `meownary schema` print versioned
  JSON Schemas for plans, rules, specs and events.
- **Clean and undo**: `meownary clean` scrubs markers by category or signature
  id, or deletes whole files with `--file --force`. Every edit is snapshotted to
  a trash store and journaled first, so `meownary undo` (or `undo --all`)
  restores the original bytes. Risky edits need `--force`, corrupting ones are
  refused, and `--dry-run` reports the same decisions without writing.
- **Interactive view**: `meownary <path>` opens a terminal view over a
  streaming scan, one folder at a time with its subfolders first, each folder
  showing its own progress, file count and findings, with details, buckets,
  bulk actions, and undo. The header carries the removable, alert, warn and
  notice counts, findings sit under a header per severity, and the peek names
  the highlighted finding's severity, confidence and id. Each deattributed
  copy shows its verification, skipped files are summed up by reason, and
  `u` previews the newest undo group before `y` reverts it. Plans, copies,
  scrubs, deletes and undo run off the input thread behind a rainbow progress
  bar naming the file in work, and `esc` stops after the current file. The
  picker browses with the same keys, reads folders in the background, and
  keeps recent picks and places as a numbered jump group.
- **Headless scan**: `meownary scan` streams results in a stable order, with one
  line per file, aligned finding rows, a summary line, severity color on a
  terminal (respecting `NO_COLOR` and `--no-color`), and a progress counter on
  stderr.
- **JSON output**: `--json` on `scan`, `clean`, and `undo` prints JSON Lines
  events (`identify`, `finding`, `would_clean`, `cleaned`, `skipped`, `undone`,
  `done`), with finding detail, marker regions, skip reasons, and the exit code.
- **Exit codes**: 0 ok, 1 threshold met or nothing applied, 2 usage error,
  73 state store unavailable, 75 partial results, 101 internal error, and 130
  interrupted.
- **Prebuilt binaries**: archives for x86_64 and ARM64 Linux (static musl),
  Apple silicon and Intel macOS, and x86_64 Windows, with a `SHA256SUMS` file
  per release.

[Unreleased]: https://github.com/baairon/meownary/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/baairon/meownary/releases/tag/v0.1.0
