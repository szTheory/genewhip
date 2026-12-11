# Battery-save fixture notices

`src/save.s` is solely authored for Genewhip under the repository MIT license
(`../../LICENSE`). The program, vectors and ROM bytes are original. No
third-party source, graphics, sound, font or other bundled assets are included.
No bundled assets are present.

The ROM was built with the signed-source, source-built GNU Binutils 2.47 M68K
assembler identified by `toolchain.lock`. The assembler and its source are not
bundled. Upstream GNU licensing notices and tool provenance are enumerated in
that lock. The generated ROM declares the Genewhip-authored battery-backed SRAM
profile RA/E0/20 at 0x00200000..0x00201fff and targets the declared VA3 NTSC-U,
8 KiB 16-bit SRAM profile.

**Status: admitted.** The retained record in
[`evidence/battery-save-v1.json`](../../evidence/battery-save-v1.json) binds the
source, 16 KiB ROM, notices, lock, assembler and clean-build identities. The
deterministic manifest and independent admission test preserve those identities.

This admission supports the bounded source-defined save-continuation route only.
It does not establish whole-game compatibility, mapper behavior or hardware
behavior outside the recorded profile.
