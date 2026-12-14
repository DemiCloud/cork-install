# AGENTS.md

cork-install: manifest replayer and installer extractors for cork. The
contract lives in the cork repository, `docs/install.md`; change the
contract there first, then here.

## Ground rules

- **Pure Go**: no cgo, no external programs, standard library plus
  `namemap` from `cork-pack`, `go-toml/v2` (manifest parsing) and
  `github.com/ulikunitz/xz` (LZMA for Inno Setup; never hand-roll a decoder). Go 1.24 or lower. No `replace` directives in
  tagged releases. No dependency on doszer.
- **Deterministic output**: stable ordering, no timestamps.
- **Hostile input**: manifests and archives are untrusted (size caps,
  checksum checks, path validation). See the contract.
- **Never read, disassemble or decompile Microsoft binaries**, and never
  paste output derived from them. Write extractors from format
  documentation and permissively licensed references (unshield MIT,
  innoextract zlib); check each licence and record attribution before
  porting anything.
- **Test vectors are synthetic**: dummy files only, no game or Microsoft
  content.
- New source files start with `SPDX-License-Identifier: LGPL-2.1-or-later`.

## Git workflow

- Commit locally after every meaningful change, tests passing.
- Never push unless asked. Conventional commits (`feat:`, `fix:`, `docs:`,
  `test:`, `build:`, `chore:`).

## Privacy

- No real names, personal email addresses, home paths or hostnames in
  anything committed. Use placeholders (`Example Game`, `example.com`).
