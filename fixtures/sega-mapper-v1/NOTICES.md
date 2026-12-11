# Sega mapper fixture notices

`src/mapper.s` is solely authored for Genewhip under the repository MIT license
(`../../LICENSE`). The program, vectors and ROM bytes are original. No
third-party source, graphics, sound, font or other bundled assets are included.
No bundled assets are present.

The ROM was built with the signed-source, source-built GNU Binutils 2.47 M68K
assembler identified by `toolchain.lock`. The assembler and its source are not
bundled. Upstream GNU licensing notices and tool provenance are enumerated in
that lock. The generated 1 MiB ROM declares the "SEGA SSF" mapper marker at
0x00000100, authored page markers at 0x00000400 and 0x00080400, and the
declared VA3 NTSC-U region, targeting the documented eight-slot 512 KiB Sega
mapper profile.

**Status: admitted.** The retained record in
[`evidence/sega-mapper-v1.json`](../../evidence/sega-mapper-v1.json) binds the
source, 1 MiB ROM, notices, lock, assembler and clean-build identities. The
deterministic manifest and independent admission test preserve those identities.

This admission supports the bounded authored mapper route only. It does not
establish whole-game compatibility, SSF2 or other-mapper behavior, or hardware
behavior outside the recorded profile.
