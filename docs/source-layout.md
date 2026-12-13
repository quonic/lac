# Source layout and licenses

| Path | What it is | License |
|---|---|---|
| `bpf/` | Kernel-side eBPF programs (C) | GPL-2.0-only |
| `lacd/` | Daemon that loads them and prints records (Odin) | AGPL-3.0-or-later |
| `lacd/crosscheck/` | The comparisons between lists, with unit tests | AGPL-3.0-or-later |
| `lacd/buildid/` | Reads the build ID in a kernel module's file, compressed or not, with unit tests | AGPL-3.0-or-later |
| `evidence/` | The format of signed reports and attestations, the checks on them, and the requirements a receiver can add, with unit tests | AGPL-3.0-or-later |
| `verify/` | `lac-verify`, which runs those checks for a receiver | AGPL-3.0-or-later |
| `tpm/` | Speaks to the TPM; used by lacd and lac-hwcheck | AGPL-3.0-or-later |
| `hwcheck/` | `lac-hwcheck`, which tries the TPM checks on a real machine | AGPL-3.0-or-later |
| `ekfetch/` | `lac-ek-fetch`, which fetches a firmware TPM's EK certificates from its maker for lacd to send | AGPL-3.0-or-later |
| `ekroots/`, `tools/update-ek-roots`, `tools/ekroots-unchained`, `tools/microsoft-root-ca-2011.pem` | The TPM makers' certificate authorities that EK certificates are checked against, built into lac-verify and lac-hwcheck, the script that fetches them, the program it lists those that do not chain with, and Microsoft's code-signing root it checks their collection's signature against | AGPL-3.0-or-later |
| `.forgejo/workflows/update-ek-roots.yml` | The monthly job that proposes a refresh of `ekroots/` | AGPL-3.0-or-later |
| `client/` | Library a game builds in to register itself and fetch its reports (C) | MPL-2.0 |
| `client/lac/` | `lac`, the same as a program, for games that cannot build the library in (Odin) | MPL-2.0 |
| `packaging/` | The systemd units, the RPM spec, an SELinux policy module, and the note on licenses that goes in the tarball of static programs | AGPL-3.0-or-later |
| `tests/fixtures/` | Stand-in games and a stand-in cheat, for the tests | AGPL-3.0-or-later |
| `tests/vm/`, `tools/vmtest`, `tools/vmtest-selinux` | End-to-end tests that run in a VM | AGPL-3.0-or-later |
| `docs/schema/` | JSON Schemas of the records lacd prints, the verdicts lac-verify prints and its state file | AGPL-3.0-or-later |
| `tools/schema/`, `tools/schema-check/` | The part of JSON Schema those use, with unit tests, and the program the VM tests check their output with | AGPL-3.0-or-later |
| `tools/check-bpf-no-usermem` | Build check: the BPF object cannot touch user memory | AGPL-3.0-or-later |
| `tools/selinux-link` | Build check: the SELinux module fits this machine's policy | AGPL-3.0-or-later |
| `third_party/libbpf` | Pinned libbpf, linked statically | LGPL-2.1 OR BSD-2-Clause |

Why three licenses:

- The kernel only loads LSM programs that declare a GPL-compatible license,
  and AGPL-3.0 is not compatible with the kernel's GPL-2.0, so `bpf/` is
  GPL-2.0-only.
- The client is linked into games, or shipped with them. Under MPL-2.0,
  changes to the client's own files must be published, but the game keeps its
  own license.
- Everything else is AGPL-3.0-or-later, so that changes to LAC stay open.
