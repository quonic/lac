<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# What the programs in this tarball are made of

The programs are linked statically: each holds, besides LAC's own code, the
libraries named below, under their own licenses. The full texts are in this
directory. The source of LAC, which builds these programs again with
`make dist-bin`, is at https://git.spyingwind.com/quonic/lac.

| Program | LAC's code | Linked in |
|---|---|---|
| `lacd` | AGPL-3.0-or-later; its eBPF programs GPL-2.0-only | libbpf, libelf, zlib, zstd, the GNU C library, Odin's core library with its parts from compiler-rt, zlib-ng, fiat-crypto and BearSSL, fast_float and Zmij, the Unicode Character Database, a table from Go and blitsort |
| `lac` | MPL-2.0 | Odin's core library (no C library) |
| `lac-verify` | AGPL-3.0-or-later | the GNU C library, Odin's core library with its parts from compiler-rt, fiat-crypto and BearSSL, fast_float and Zmij, the Unicode Character Database, a table from Go and blitsort |
| `lac-ek-fetch` | AGPL-3.0-or-later | the GNU C library, Odin's core library with its parts from compiler-rt, fast_float and Zmij, the Unicode Character Database and a table from Go |
| `liblac_client.a`, `lac_client.h` | MPL-2.0 | nothing |
| `lac.pp`, the units | AGPL-3.0-or-later | nothing |

| Library | License | Text here |
|---|---|---|
| LAC | AGPL-3.0-or-later | `LICENSE` |
| LAC's eBPF programs | GPL-2.0-only | `bpf/LICENSE` |
| LAC's client | MPL-2.0 | `client/LICENSE` |
| libbpf, the copy in LAC's `third_party/libbpf` | LGPL-2.1 OR BSD-2-Clause | `libbpf/` |
| Odin's core library | Zlib | `odin/LICENSE` |
| The part of Odin's runtime from LLVM's compiler-rt (`runtime.fixuint` and `runtime.fixint`, which turn floats into 128-bit integers) | Apache-2.0 WITH LLVM-exception | `odin/LICENSE-compiler-rt.txt` |
| The part of Odin's deflate from zlib-ng | Zlib | `odin/LICENSE-zlib-ng.md` |
| The parts of Odin's `core:crypto` from fiat-crypto (field arithmetic) and BearSSL (big integers, RSA, AES, constant-time helpers) | BSD-1-Clause | none: it asks for its notice only in source, which Odin's files keep |
| The parts of Odin's `core:strconv` from fast_float and Zmij (reading and writing floats) | BSL-1.0 | none: it asks for nothing in compiled programs |
| Odin's Unicode tables, generated from the Unicode Character Database | Unicode-3.0 | `odin/LICENSE-unicode.txt`, taken from Odin's `core/unicode/generated.odin` |
| The part of Odin's sort from blitsort | Unlicense | none: it asks for nothing |
| Odin's table of Latin-1 character properties (`core/unicode/tables.odin`), which follows Go's and carries no notice of its own | BSD-3-Clause, Go's license, shipped to be safe | `odin/LICENSE-go.txt` |
| libelf, from elfutils | GPL-2.0-or-later OR LGPL-3.0-or-later | `elfutils-libelf/`, from the building machine |
| zstd | BSD-3-Clause OR GPL-2.0-only | `libzstd/`, from the building machine |
| the GNU C library | LGPL-2.1-or-later, and the notices in its `LICENSES` | `glibc/`, from the building machine |
| zlib (zlib-ng in its zlib-compatible form, on Fedora) | Zlib | below |

The versions of libelf, zstd, zlib and the C library are those of the
machine the tarball was built on. The LGPL lets you link these programs
with another version of a library under it: build them again from LAC's
source, with that version installed.

## zlib

```text
Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler

This software is provided 'as-is', without any express or implied
warranty.  In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.
```
