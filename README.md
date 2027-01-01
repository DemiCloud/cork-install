# cork-install

Turns the installer of a legally owned Windows 9x game disc into data and
replays it: a *manifest* records what an installer does, and a *replayer*
applies it to the files extracted from the disc, producing the installed
tree, `INSTALL.REG` and INI files for the
[Cork](https://github.com/DemiCloud/Cork) runtime. No Windows needed.

Status: replayer, regedit, INI, output hash, and extractors for loose files,
Microsoft CAB (stored/MSZIP/LZX, globbed multi-cabinet sets) and
InstallShield `ISc(` cabinets, and Inno Setup 5.1.5 and later (5.x, 6.x; older
Inno is reported as unsupported). The contract is cork `docs/install.md`.

- `cork-install scan [-label L] [-loose] [-o FILE] DIR` drafts a manifest
  (files only, no registry/INI) from an extracted disc: InstallShield and
  CAB payloads, or loose discs with an InstallShield 3 script. Own and DOS
  installers are reported as `unknown` (exit 3). Known redistributables are
  listed under `[[skip]]`. Notes also name the installer technologies found
  from setup-program signatures (`scan.DetectInstaller`: InstallShield,
  Inno, NSIS, Wise, MSI, Sierra), without running anything.
- `cork-install install [-label L] [-loose] [-m FILE] DIR OUT` scans DIR (or
  uses the manifest FILE) and replays it into the directory OUT.
- `Result.Dirs` lists the manifest's `[[dir]]` entries (empty output
  directories); the consumer creates them.
- Pure Go, no cgo, no external programs, deterministic output.
- Input is a list of `fs.FS` (one per disc); output goes through a supplied
  writer.
- Depends only on `namemap` from
  [cork-pack](https://github.com/DemiCloud/cork-pack). Does not depend on doszer.
- Conformance vectors: `testdata/conformance/`.
- Licence: LGPL-2.1-or-later (`COPYING`).
