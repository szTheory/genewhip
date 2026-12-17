# Pinned CPU semantic evidence

These tests compare Genewhip's 68000 data-movement, arithmetic, control-flow, bit,
logic, shift/rotate and status-register behavior with
[SingleStepTests/m68000](https://github.com/SingleStepTests/m68000/tree/64b253116a3de04aaac4346c43680960dc9b67e5)
revision `64b253116a3de04aaac4346c43680960dc9b67e5`. The corpus was generated
with MAME's microcoded M68000. It is **oracle agreement, not independently
measured hardware evidence**. Upstream does not give an exact MAME generator
revision; that ancestry detail remains unknown. The original Genewhip system
diagnostic has its own authored expectations and is a separate evidence class.

## Admission and identity

`manifest.json` identifies exact upstream binary paths, sizes, SHA256 hashes,
license, decoder and README hashes. The MIT license was reviewed before data
admission. `upstream/LICENSE` retains the complete notice. `upstream/decode.py`
and `upstream/README.md` are unmodified pinned copies; decoder review found only
binary parsing and explicit local conversion, no network or package installation.
Only its parsing functions are used, after binary hash verification. No MAME CPU
code is included. Test data is not linked into or required by the installed core.

`selected.json` is a deterministic stratified sample: up to 16 applicable records
per declared sub-form, ranked by `SHA-256("<source>:<index>")`, preserving all
fields including unsupported cases. Selection reads only the applicability
predicate, never an observed pass/fail. The scheduled lane runs every record of
every named source. Every processed record receives an outcome. The selected-lane
`--report` retains all rows; the streaming full report retains the per-source and
per-sub-form aggregates plus the denominators, and `--outcomes FILE` writes the
full-lane per-record rows as NDJSON.

Each source row names its `family` and `sub_forms`: the number of records per
mnemonic form (for example `ADD`, `ADDI`, `ADDQ` inside `ADD.b`), classified from
the opcode word. Register, immediate and memory variants of one mnemonic are separate
sub-forms (`BTST.reg`, `BTST.imm`, `ASL`, `ASL.mem`). The sum must equal the source's `tests`, a decoded record that
falls outside its source's declared sub-forms is an infrastructure error, and the
full lane requires the decoded totals to match the manifest. A mismatch is reported
as `sub-form denominator mismatch`.

The upstream tree has 127 binary files and `manifest.json` enumerates all of them:
317,500 records in total. 125 files are admitted and 2
(`v1/ILLEGAL_LINEA.json.bin`, `v1/ILLEGAL_LINEF.json.bin`) are excluded at file
level as `exception-frame`, so `admitted + excluded = 127` (125 + 2). Every upstream
file is either admitted or explicitly excluded; none is silently absent and no
record leaves the denominator. Within the admitted set, records whose sub-form is
not implemented are gated and classified rather than silently skipped.

Admission includes upstream's unresolved **TAS** five-cycle read-modify-write
timing and **TRAPV** S-bit triggering caveats. Those files carry an
`upstream-caveat` marker beside their record classes; the marker is not a sixth
record class (the taxonomy is the five classes below), and neither caveat is
counted as a pass.

### Scheduled-lane denominators

<!-- counts:begin -->
| Source | Records | Pass | Fail | Unsupported | Excluded | state-user-trace | state-supervisor-write | address-error-frame | exception-frame | instruction-form |
|---|---|---|---|---|---|---|---|---|---|---|
| `v1/ABCD.json.bin` | 2500 | 595 | 0 | 0 | 1905 | 1905 | 0 | 0 | 0 | 0 |
| `v1/ADD.b.json.bin` | 2500 | 628 | 0 | 0 | 1872 | 1872 | 0 | 0 | 0 | 0 |
| `v1/ADD.l.json.bin` | 2500 | 389 | 0 | 248 | 1863 | 1863 | 0 | 248 | 0 | 0 |
| `v1/ADD.w.json.bin` | 2500 | 397 | 0 | 230 | 1873 | 1873 | 0 | 230 | 0 | 0 |
| `v1/ADDA.l.json.bin` | 2500 | 444 | 0 | 191 | 1865 | 1865 | 0 | 191 | 0 | 0 |
| `v1/ADDA.w.json.bin` | 2500 | 436 | 0 | 211 | 1853 | 1853 | 0 | 211 | 0 | 0 |
| `v1/ADDX.b.json.bin` | 2500 | 627 | 0 | 0 | 1873 | 1873 | 0 | 0 | 0 | 0 |
| `v1/ADDX.l.json.bin` | 2500 | 424 | 0 | 205 | 1871 | 1871 | 0 | 205 | 0 | 0 |
| `v1/ADDX.w.json.bin` | 2500 | 402 | 0 | 200 | 1898 | 1898 | 0 | 200 | 0 | 0 |
| `v1/AND.b.json.bin` | 2500 | 629 | 0 | 0 | 1871 | 1871 | 0 | 0 | 0 | 0 |
| `v1/AND.l.json.bin` | 2500 | 348 | 0 | 251 | 1901 | 1901 | 0 | 251 | 0 | 0 |
| `v1/AND.w.json.bin` | 2500 | 379 | 0 | 257 | 1864 | 1864 | 0 | 257 | 0 | 0 |
| `v1/ANDItoCCR.json.bin` | 2500 | 658 | 0 | 0 | 1842 | 1842 | 0 | 0 | 0 | 0 |
| `v1/ANDItoSR.json.bin` | 2500 | 324 | 0 | 314 | 1862 | 1862 | 314 | 0 | 0 | 0 |
| `v1/ASL.b.json.bin` | 2500 | 654 | 0 | 0 | 1846 | 1846 | 0 | 0 | 0 | 0 |
| `v1/ASL.l.json.bin` | 2500 | 542 | 0 | 0 | 1958 | 1958 | 0 | 0 | 0 | 0 |
| `v1/ASL.w.json.bin` | 2500 | 559 | 0 | 59 | 1882 | 1882 | 0 | 59 | 0 | 0 |
| `v1/ASR.b.json.bin` | 2500 | 661 | 0 | 0 | 1839 | 1839 | 0 | 0 | 0 | 0 |
| `v1/ASR.l.json.bin` | 2500 | 656 | 0 | 0 | 1844 | 1844 | 0 | 0 | 0 | 0 |
| `v1/ASR.w.json.bin` | 2500 | 578 | 0 | 52 | 1870 | 1870 | 0 | 52 | 0 | 0 |
| `v1/BCHG.json.bin` | 2500 | 641 | 0 | 0 | 1859 | 1859 | 0 | 0 | 0 | 0 |
| `v1/BCLR.json.bin` | 2500 | 646 | 0 | 0 | 1854 | 1854 | 0 | 0 | 0 | 0 |
| `v1/BSET.json.bin` | 2500 | 631 | 0 | 0 | 1869 | 1869 | 0 | 0 | 0 | 0 |
| `v1/BSR.json.bin` | 2500 | 277 | 0 | 352 | 1871 | 1871 | 0 | 352 | 0 | 0 |
| `v1/BTST.json.bin` | 2500 | 634 | 0 | 0 | 1866 | 1866 | 0 | 0 | 0 | 0 |
| `v1/Bcc.json.bin` | 2500 | 470 | 0 | 168 | 1862 | 1862 | 0 | 168 | 0 | 0 |
| `v1/CHK.json.bin` | 2500 | 44 | 0 | 555 | 1901 | 1901 | 0 | 249 | 306 | 0 |
| `v1/CLR.b.json.bin` | 2500 | 617 | 0 | 0 | 1883 | 1883 | 0 | 0 | 0 | 0 |
| `v1/CLR.l.json.bin` | 2500 | 379 | 0 | 229 | 1892 | 1892 | 0 | 229 | 0 | 0 |
| `v1/CLR.w.json.bin` | 2500 | 372 | 0 | 233 | 1895 | 1895 | 0 | 233 | 0 | 0 |
| `v1/CMP.b.json.bin` | 2500 | 665 | 0 | 0 | 1835 | 1835 | 0 | 0 | 0 | 0 |
| `v1/CMP.l.json.bin` | 2500 | 377 | 0 | 229 | 1894 | 1894 | 0 | 229 | 0 | 0 |
| `v1/CMP.w.json.bin` | 2500 | 387 | 0 | 231 | 1882 | 1882 | 0 | 231 | 0 | 0 |
| `v1/CMPA.l.json.bin` | 2500 | 421 | 0 | 208 | 1871 | 1871 | 0 | 208 | 0 | 0 |
| `v1/CMPA.w.json.bin` | 2500 | 403 | 0 | 220 | 1877 | 1877 | 0 | 220 | 0 | 0 |
| `v1/DBcc.json.bin` | 2500 | 475 | 0 | 149 | 1876 | 1876 | 0 | 149 | 0 | 0 |
| `v1/DIVS.json.bin` | 2500 | 348 | 0 | 243 | 1909 | 1909 | 0 | 243 | 0 | 0 |
| `v1/DIVU.json.bin` | 2500 | 380 | 0 | 237 | 1883 | 1883 | 0 | 237 | 0 | 0 |
| `v1/EOR.b.json.bin` | 2500 | 607 | 0 | 0 | 1893 | 1893 | 0 | 0 | 0 | 0 |
| `v1/EOR.l.json.bin` | 2500 | 376 | 0 | 213 | 1911 | 1911 | 0 | 213 | 0 | 0 |
| `v1/EOR.w.json.bin` | 2500 | 383 | 0 | 252 | 1865 | 1865 | 0 | 252 | 0 | 0 |
| `v1/EORItoCCR.json.bin` | 2500 | 665 | 0 | 0 | 1835 | 1835 | 0 | 0 | 0 | 0 |
| `v1/EORItoSR.json.bin` | 2500 | 143 | 0 | 488 | 1869 | 1869 | 488 | 0 | 0 | 0 |
| `v1/EXG.json.bin` | 2500 | 642 | 0 | 0 | 1858 | 1858 | 0 | 0 | 0 | 0 |
| `v1/EXT.l.json.bin` | 2500 | 599 | 0 | 0 | 1901 | 1901 | 0 | 0 | 0 | 0 |
| `v1/EXT.w.json.bin` | 2500 | 611 | 0 | 0 | 1889 | 1889 | 0 | 0 | 0 | 0 |
| `v1/ILLEGAL_LINEA.json.bin` | 2500 | 0 | 0 | 0 | 2500 | 1901 | 0 | 0 | 599 | 0 |
| `v1/ILLEGAL_LINEF.json.bin` | 2500 | 0 | 0 | 0 | 2500 | 1863 | 0 | 0 | 637 | 0 |
| `v1/JMP.json.bin` | 2500 | 337 | 0 | 332 | 1831 | 1831 | 0 | 332 | 0 | 0 |
| `v1/JSR.json.bin` | 2500 | 328 | 0 | 269 | 1903 | 1903 | 0 | 269 | 0 | 0 |
| `v1/LEA.json.bin` | 2500 | 614 | 0 | 0 | 1886 | 1886 | 0 | 0 | 0 | 0 |
| `v1/LINK.json.bin` | 2500 | 651 | 0 | 0 | 1849 | 1849 | 0 | 0 | 0 | 0 |
| `v1/LSL.b.json.bin` | 2500 | 635 | 0 | 0 | 1865 | 1865 | 0 | 0 | 0 | 0 |
| `v1/LSL.l.json.bin` | 2500 | 607 | 0 | 0 | 1893 | 1893 | 0 | 0 | 0 | 0 |
| `v1/LSL.w.json.bin` | 2500 | 532 | 0 | 78 | 1890 | 1890 | 0 | 78 | 0 | 0 |
| `v1/LSR.b.json.bin` | 2500 | 632 | 0 | 0 | 1868 | 1868 | 0 | 0 | 0 | 0 |
| `v1/LSR.l.json.bin` | 2500 | 619 | 0 | 0 | 1881 | 1881 | 0 | 0 | 0 | 0 |
| `v1/LSR.w.json.bin` | 2500 | 569 | 0 | 85 | 1846 | 1846 | 0 | 85 | 0 | 0 |
| `v1/MOVE.b.json.bin` | 2500 | 613 | 0 | 0 | 1887 | 1887 | 0 | 0 | 0 | 0 |
| `v1/MOVE.l.json.bin` | 2500 | 258 | 0 | 370 | 1872 | 1872 | 0 | 370 | 0 | 0 |
| `v1/MOVE.q.json.bin` | 2500 | 652 | 0 | 0 | 1848 | 1848 | 0 | 0 | 0 | 0 |
| `v1/MOVE.w.json.bin` | 2500 | 248 | 0 | 379 | 1873 | 1873 | 0 | 379 | 0 | 0 |
| `v1/MOVEA.l.json.bin` | 2500 | 400 | 0 | 222 | 1878 | 1878 | 0 | 222 | 0 | 0 |
| `v1/MOVEA.w.json.bin` | 2500 | 420 | 0 | 206 | 1874 | 1874 | 0 | 206 | 0 | 0 |
| `v1/MOVEM.l.json.bin` | 2500 | 316 | 0 | 298 | 1886 | 1886 | 0 | 298 | 0 | 0 |
| `v1/MOVEM.w.json.bin` | 2500 | 332 | 0 | 312 | 1856 | 1856 | 0 | 312 | 0 | 0 |
| `v1/MOVEP.l.json.bin` | 2500 | 622 | 0 | 0 | 1878 | 1878 | 0 | 0 | 0 | 0 |
| `v1/MOVEP.w.json.bin` | 2500 | 644 | 0 | 0 | 1856 | 1856 | 0 | 0 | 0 | 0 |
| `v1/MOVEfromSR.json.bin` | 2500 | 389 | 0 | 237 | 1874 | 1874 | 0 | 237 | 0 | 0 |
| `v1/MOVEfromUSP.json.bin` | 2500 | 666 | 0 | 0 | 1834 | 1834 | 0 | 0 | 0 | 0 |
| `v1/MOVEtoCCR.json.bin` | 2500 | 402 | 0 | 241 | 1857 | 1857 | 0 | 241 | 0 | 0 |
| `v1/MOVEtoSR.json.bin` | 2500 | 90 | 0 | 524 | 1886 | 1886 | 306 | 218 | 0 | 0 |
| `v1/MOVEtoUSP.json.bin` | 2500 | 662 | 0 | 0 | 1838 | 1838 | 0 | 0 | 0 | 0 |
| `v1/MULS.json.bin` | 2500 | 398 | 0 | 265 | 1837 | 1837 | 0 | 265 | 0 | 0 |
| `v1/MULU.json.bin` | 2500 | 403 | 0 | 242 | 1855 | 1855 | 0 | 242 | 0 | 0 |
| `v1/NBCD.json.bin` | 2500 | 624 | 0 | 0 | 1876 | 1876 | 0 | 0 | 0 | 0 |
| `v1/NEG.b.json.bin` | 2500 | 605 | 0 | 0 | 1895 | 1895 | 0 | 0 | 0 | 0 |
| `v1/NEG.l.json.bin` | 2500 | 398 | 0 | 254 | 1848 | 1848 | 0 | 254 | 0 | 0 |
| `v1/NEG.w.json.bin` | 2500 | 340 | 0 | 251 | 1909 | 1909 | 0 | 251 | 0 | 0 |
| `v1/NEGX.b.json.bin` | 2500 | 629 | 0 | 0 | 1871 | 1871 | 0 | 0 | 0 | 0 |
| `v1/NEGX.l.json.bin` | 2500 | 359 | 0 | 231 | 1910 | 1910 | 0 | 231 | 0 | 0 |
| `v1/NEGX.w.json.bin` | 2500 | 377 | 0 | 227 | 1896 | 1896 | 0 | 227 | 0 | 0 |
| `v1/NOP.json.bin` | 2500 | 673 | 0 | 0 | 1827 | 1827 | 0 | 0 | 0 | 0 |
| `v1/NOT.b.json.bin` | 2500 | 612 | 0 | 0 | 1888 | 1888 | 0 | 0 | 0 | 0 |
| `v1/NOT.l.json.bin` | 2500 | 359 | 0 | 255 | 1886 | 1886 | 0 | 255 | 0 | 0 |
| `v1/NOT.w.json.bin` | 2500 | 355 | 0 | 269 | 1876 | 1876 | 0 | 269 | 0 | 0 |
| `v1/OR.b.json.bin` | 2500 | 602 | 0 | 0 | 1898 | 1898 | 0 | 0 | 0 | 0 |
| `v1/OR.l.json.bin` | 2500 | 359 | 0 | 286 | 1855 | 1855 | 0 | 286 | 0 | 0 |
| `v1/OR.w.json.bin` | 2500 | 353 | 0 | 265 | 1882 | 1882 | 0 | 265 | 0 | 0 |
| `v1/ORItoCCR.json.bin` | 2500 | 609 | 0 | 0 | 1891 | 1891 | 0 | 0 | 0 | 0 |
| `v1/ORItoSR.json.bin` | 2500 | 320 | 0 | 288 | 1892 | 1892 | 288 | 0 | 0 | 0 |
| `v1/PEA.json.bin` | 2500 | 666 | 0 | 0 | 1834 | 1834 | 0 | 0 | 0 | 0 |
| `v1/RESET.json.bin` | 2500 | 616 | 0 | 0 | 1884 | 1884 | 0 | 0 | 0 | 0 |
| `v1/ROL.b.json.bin` | 2500 | 632 | 0 | 0 | 1868 | 1868 | 0 | 0 | 0 | 0 |
| `v1/ROL.l.json.bin` | 2500 | 620 | 0 | 0 | 1880 | 1880 | 0 | 0 | 0 | 0 |
| `v1/ROL.w.json.bin` | 2500 | 550 | 0 | 84 | 1866 | 1866 | 0 | 84 | 0 | 0 |
| `v1/ROR.b.json.bin` | 2500 | 670 | 0 | 0 | 1830 | 1830 | 0 | 0 | 0 | 0 |
| `v1/ROR.l.json.bin` | 2500 | 616 | 0 | 0 | 1884 | 1884 | 0 | 0 | 0 | 0 |
| `v1/ROR.w.json.bin` | 2500 | 553 | 0 | 75 | 1872 | 1872 | 0 | 75 | 0 | 0 |
| `v1/ROXL.b.json.bin` | 2500 | 631 | 0 | 0 | 1869 | 1869 | 0 | 0 | 0 | 0 |
| `v1/ROXL.l.json.bin` | 2500 | 638 | 0 | 0 | 1862 | 1862 | 0 | 0 | 0 | 0 |
| `v1/ROXL.w.json.bin` | 2500 | 557 | 0 | 69 | 1874 | 1874 | 0 | 69 | 0 | 0 |
| `v1/ROXR.b.json.bin` | 2500 | 618 | 0 | 0 | 1882 | 1882 | 0 | 0 | 0 | 0 |
| `v1/ROXR.l.json.bin` | 2500 | 609 | 0 | 0 | 1891 | 1891 | 0 | 0 | 0 | 0 |
| `v1/ROXR.w.json.bin` | 2500 | 551 | 0 | 74 | 1875 | 1875 | 0 | 74 | 0 | 0 |
| `v1/RTE.json.bin` | 2500 | 84 | 0 | 520 | 1896 | 1896 | 446 | 74 | 0 | 0 |
| `v1/RTR.json.bin` | 2500 | 337 | 0 | 330 | 1833 | 1833 | 0 | 330 | 0 | 0 |
| `v1/RTS.json.bin` | 2500 | 298 | 0 | 294 | 1908 | 1908 | 0 | 294 | 0 | 0 |
| `v1/SBCD.json.bin` | 2500 | 612 | 0 | 0 | 1888 | 1888 | 0 | 0 | 0 | 0 |
| `v1/STOP.json.bin` | 2500 | 162 | 0 | 470 | 1868 | 1868 | 470 | 0 | 0 | 0 |
| `v1/SUB.b.json.bin` | 2500 | 597 | 0 | 0 | 1903 | 1903 | 0 | 0 | 0 | 0 |
| `v1/SUB.l.json.bin` | 2500 | 408 | 0 | 226 | 1866 | 1866 | 0 | 226 | 0 | 0 |
| `v1/SUB.w.json.bin` | 2500 | 417 | 0 | 241 | 1842 | 1842 | 0 | 241 | 0 | 0 |
| `v1/SUBA.l.json.bin` | 2500 | 408 | 0 | 198 | 1894 | 1894 | 0 | 198 | 0 | 0 |
| `v1/SUBA.w.json.bin` | 2500 | 417 | 0 | 208 | 1875 | 1875 | 0 | 208 | 0 | 0 |
| `v1/SUBX.b.json.bin` | 2500 | 279 | 0 | 0 | 2221 | 1904 | 0 | 0 | 0 | 317 |
| `v1/SUBX.l.json.bin` | 2500 | 109 | 0 | 201 | 2190 | 1869 | 0 | 201 | 0 | 321 |
| `v1/SUBX.w.json.bin` | 2500 | 112 | 0 | 216 | 2172 | 1890 | 0 | 216 | 0 | 282 |
| `v1/SWAP.json.bin` | 2500 | 631 | 0 | 0 | 1869 | 1869 | 0 | 0 | 0 | 0 |
| `v1/Scc.json.bin` | 2500 | 639 | 0 | 0 | 1861 | 1861 | 0 | 0 | 0 | 0 |
| `v1/TAS.json.bin` | 2500 | 616 | 0 | 0 | 1884 | 1884 | 0 | 0 | 0 | 0 |
| `v1/TRAP.json.bin` | 2500 | 651 | 0 | 0 | 1849 | 1849 | 0 | 0 | 0 | 0 |
| `v1/TRAPV.json.bin` | 2500 | 339 | 0 | 349 | 1812 | 1812 | 0 | 0 | 349 | 0 |
| `v1/TST.b.json.bin` | 2500 | 646 | 0 | 0 | 1854 | 1854 | 0 | 0 | 0 | 0 |
| `v1/TST.l.json.bin` | 2500 | 363 | 0 | 242 | 1895 | 1895 | 0 | 242 | 0 | 0 |
| `v1/TST.w.json.bin` | 2500 | 391 | 0 | 251 | 1858 | 1858 | 0 | 251 | 0 | 0 |
| `v1/UNLINK.json.bin` | 2500 | 351 | 0 | 257 | 1892 | 1892 | 0 | 257 | 0 | 0 |
| All | 317500 | 60530 | 0 | 16916 | 240054 | 237898 | 2312 | 13949 | 1891 | 920 |
<!-- counts:end -->

Only supervisor, non-trace states (`SR & 0xA000 == 0x2000`) apply. User and trace
states need stack switching and trace exceptions and are excluded.
Vectors whose upstream transactions contain an address-error access are excluded
(`address-error frame not modeled`): the core stops at the odd access
with `GW_STOP_UNSUPPORTED_ADDRESS`, and the harness requires that stop to coincide
with an upstream address-error vector, otherwise it is a failure. Unsupported
is never a pass. Records the core cannot execute are reported as `instruction form not
implemented`; the sub-form is gated in `manifest.json` and counted as
`instruction-form` rather than run, so unimplemented forms stay visible without
ever counting as a pass.
`LINEA`/`LINEF` and the register form of `SUBX` are pinned
sources that remain gated as unimplemented instruction forms. `LINK.A7` and
`UNLINK.A7` are implemented, so their applicable records are dispatched rather
than gated.

A taken branch, jump or return to an odd address would raise an address error on the
next fetch; the core stops with `GW_STOP_UNSUPPORTED_ADDRESS` and these vectors are
classified `address-error-frame`. An SR write that clears S or sets T (ANDI/EORI/ORI
to SR, MOVE to SR) stops with `GW_STOP_UNSUPPORTED_STATE` and is classified
`state-supervisor-write`; records that begin in user or trace state are classified
`state-user-trace`. An undeterminable class is an infrastructure error, never a pass.

### Exclusion taxonomy

Every non-pass/non-fail record carries exactly one of five record classes; a
pass or fail is a semantic observation and carries none. The classes are closed
and applied first-applicable in this precedence order: `state-user-trace`,
`state-supervisor-write`, `address-error-frame`, `exception-frame`,
`instruction-form`. `upstream-caveat` is a separate per-file marker on `TAS` and
`TRAPV`, not a sixth competing record class; a caveated record that runs is
classified by what happened to it and is never hidden behind the marker.
`GW_STOP_UNSUPPORTED_STATE` is never reported as user or trace state: the adapter
distinguishes the state classes from what the record actually is. Two files are
excluded at file level as `exception-frame` (`v1/ILLEGAL_LINEA.json.bin`,
`v1/ILLEGAL_LINEF.json.bin`); their records remain visible in the denominator under
each record's own class and never count as a pass.

### Per-sub-form denominators

Sub-form totals are record counts of each source file, with records split into
applicable pass and unsupported for any reason (unsupported or excluded), as in the
table above (scheduled lane):

<!-- forms:begin -->
| Source | Sub-form | Records | Applicable pass | Unsupported (all reasons) |
|---|---|---|---|---|
| `v1/ABCD.json.bin` | ABCD.mem | 1244 | 297 | 947 |
| `v1/ABCD.json.bin` | ABCD.reg | 1256 | 298 | 958 |
| `v1/ADD.b.json.bin` | ADD | 1561 | 399 | 1162 |
| `v1/ADD.b.json.bin` | ADDI | 116 | 37 | 79 |
| `v1/ADD.b.json.bin` | ADDQ | 823 | 192 | 631 |
| `v1/ADD.l.json.bin` | ADD | 1538 | 233 | 1305 |
| `v1/ADD.l.json.bin` | ADDI | 90 | 10 | 80 |
| `v1/ADD.l.json.bin` | ADDQ | 872 | 146 | 726 |
| `v1/ADD.w.json.bin` | ADD | 1538 | 249 | 1289 |
| `v1/ADD.w.json.bin` | ADDI | 91 | 15 | 76 |
| `v1/ADD.w.json.bin` | ADDQ | 871 | 133 | 738 |
| `v1/ADDA.l.json.bin` | ADDA | 2500 | 444 | 2056 |
| `v1/ADDA.w.json.bin` | ADDA | 2500 | 436 | 2064 |
| `v1/ADDX.b.json.bin` | ADDX.mem | 1223 | 317 | 906 |
| `v1/ADDX.b.json.bin` | ADDX.reg | 1277 | 310 | 967 |
| `v1/ADDX.l.json.bin` | ADDX.mem | 1255 | 106 | 1149 |
| `v1/ADDX.l.json.bin` | ADDX.reg | 1245 | 318 | 927 |
| `v1/ADDX.w.json.bin` | ADDX.mem | 1238 | 105 | 1133 |
| `v1/ADDX.w.json.bin` | ADDX.reg | 1262 | 297 | 965 |
| `v1/AND.b.json.bin` | AND | 2324 | 589 | 1735 |
| `v1/AND.b.json.bin` | ANDI | 176 | 40 | 136 |
| `v1/AND.l.json.bin` | AND | 2371 | 326 | 2045 |
| `v1/AND.l.json.bin` | ANDI | 129 | 22 | 107 |
| `v1/AND.w.json.bin` | AND | 2342 | 352 | 1990 |
| `v1/AND.w.json.bin` | ANDI | 158 | 27 | 131 |
| `v1/ANDItoCCR.json.bin` | ANDItoCCR | 2500 | 658 | 1842 |
| `v1/ANDItoSR.json.bin` | ANDItoSR | 2500 | 324 | 2176 |
| `v1/ASL.b.json.bin` | ASL | 2500 | 654 | 1846 |
| `v1/ASL.l.json.bin` | ASL | 2500 | 542 | 1958 |
| `v1/ASL.w.json.bin` | ASL | 1890 | 476 | 1414 |
| `v1/ASL.w.json.bin` | ASL.mem | 610 | 83 | 527 |
| `v1/ASR.b.json.bin` | ASR | 2500 | 661 | 1839 |
| `v1/ASR.l.json.bin` | ASR | 2500 | 656 | 1844 |
| `v1/ASR.w.json.bin` | ASR | 1903 | 496 | 1407 |
| `v1/ASR.w.json.bin` | ASR.mem | 597 | 82 | 515 |
| `v1/BCHG.json.bin` | BCHG.imm | 275 | 71 | 204 |
| `v1/BCHG.json.bin` | BCHG.reg | 2225 | 570 | 1655 |
| `v1/BCLR.json.bin` | BCLR.imm | 296 | 69 | 227 |
| `v1/BCLR.json.bin` | BCLR.reg | 2204 | 577 | 1627 |
| `v1/BSET.json.bin` | BSET.imm | 281 | 62 | 219 |
| `v1/BSET.json.bin` | BSET.reg | 2219 | 569 | 1650 |
| `v1/BSR.json.bin` | BSR | 2500 | 277 | 2223 |
| `v1/BTST.json.bin` | BTST.imm | 260 | 51 | 209 |
| `v1/BTST.json.bin` | BTST.reg | 2240 | 583 | 1657 |
| `v1/Bcc.json.bin` | BRA | 166 | 21 | 145 |
| `v1/Bcc.json.bin` | Bcc | 2334 | 449 | 1885 |
| `v1/CHK.json.bin` | CHK | 2500 | 44 | 2456 |
| `v1/CLR.b.json.bin` | CLR | 2500 | 617 | 1883 |
| `v1/CLR.l.json.bin` | CLR | 2500 | 379 | 2121 |
| `v1/CLR.w.json.bin` | CLR | 2500 | 372 | 2128 |
| `v1/CMP.b.json.bin` | CMP | 1991 | 526 | 1465 |
| `v1/CMP.b.json.bin` | CMPI | 233 | 67 | 166 |
| `v1/CMP.b.json.bin` | CMPM | 276 | 72 | 204 |
| `v1/CMP.l.json.bin` | CMP | 2063 | 334 | 1729 |
| `v1/CMP.l.json.bin` | CMPI | 190 | 26 | 164 |
| `v1/CMP.l.json.bin` | CMPM | 247 | 17 | 230 |
| `v1/CMP.w.json.bin` | CMP | 2032 | 330 | 1702 |
| `v1/CMP.w.json.bin` | CMPI | 207 | 35 | 172 |
| `v1/CMP.w.json.bin` | CMPM | 261 | 22 | 239 |
| `v1/CMPA.l.json.bin` | CMPA | 2500 | 421 | 2079 |
| `v1/CMPA.w.json.bin` | CMPA | 2500 | 403 | 2097 |
| `v1/DBcc.json.bin` | DBcc | 2500 | 475 | 2025 |
| `v1/DIVS.json.bin` | DIVS | 2500 | 348 | 2152 |
| `v1/DIVU.json.bin` | DIVU | 2500 | 380 | 2120 |
| `v1/EOR.b.json.bin` | EOR | 2233 | 544 | 1689 |
| `v1/EOR.b.json.bin` | EORI | 267 | 63 | 204 |
| `v1/EOR.l.json.bin` | EOR | 2238 | 337 | 1901 |
| `v1/EOR.l.json.bin` | EORI | 262 | 39 | 223 |
| `v1/EOR.w.json.bin` | EOR | 2237 | 343 | 1894 |
| `v1/EOR.w.json.bin` | EORI | 263 | 40 | 223 |
| `v1/EORItoCCR.json.bin` | EORItoCCR | 2500 | 665 | 1835 |
| `v1/EORItoSR.json.bin` | EORItoSR | 2500 | 143 | 2357 |
| `v1/EXG.json.bin` | EXG.AA | 828 | 216 | 612 |
| `v1/EXG.json.bin` | EXG.DA | 838 | 214 | 624 |
| `v1/EXG.json.bin` | EXG.DD | 834 | 212 | 622 |
| `v1/EXT.l.json.bin` | EXT | 2500 | 599 | 1901 |
| `v1/EXT.w.json.bin` | EXT | 2500 | 611 | 1889 |
| `v1/ILLEGAL_LINEA.json.bin` | LINEA | 2500 | 0 | 2500 |
| `v1/ILLEGAL_LINEF.json.bin` | LINEF | 2500 | 0 | 2500 |
| `v1/JMP.json.bin` | JMP | 2500 | 337 | 2163 |
| `v1/JSR.json.bin` | JSR | 2500 | 328 | 2172 |
| `v1/LEA.json.bin` | LEA | 2500 | 614 | 1886 |
| `v1/LINK.json.bin` | LINK | 2174 | 579 | 1595 |
| `v1/LINK.json.bin` | LINK.A7 | 326 | 72 | 254 |
| `v1/LSL.b.json.bin` | LSL | 2500 | 635 | 1865 |
| `v1/LSL.l.json.bin` | LSL | 2500 | 607 | 1893 |
| `v1/LSL.w.json.bin` | LSL | 1888 | 452 | 1436 |
| `v1/LSL.w.json.bin` | LSL.mem | 612 | 80 | 532 |
| `v1/LSR.b.json.bin` | LSR | 2500 | 632 | 1868 |
| `v1/LSR.l.json.bin` | LSR | 2500 | 619 | 1881 |
| `v1/LSR.w.json.bin` | LSR | 1875 | 473 | 1402 |
| `v1/LSR.w.json.bin` | LSR.mem | 625 | 96 | 529 |
| `v1/MOVE.b.json.bin` | MOVE | 2500 | 613 | 1887 |
| `v1/MOVE.l.json.bin` | MOVE | 2500 | 258 | 2242 |
| `v1/MOVE.q.json.bin` | MOVEQ | 2500 | 652 | 1848 |
| `v1/MOVE.w.json.bin` | MOVE | 2500 | 248 | 2252 |
| `v1/MOVEA.l.json.bin` | MOVEA | 2500 | 400 | 2100 |
| `v1/MOVEA.w.json.bin` | MOVEA | 2500 | 420 | 2080 |
| `v1/MOVEM.l.json.bin` | MOVEM.l | 2500 | 316 | 2184 |
| `v1/MOVEM.w.json.bin` | MOVEM.w | 2500 | 332 | 2168 |
| `v1/MOVEP.l.json.bin` | MOVEP.l | 2500 | 622 | 1878 |
| `v1/MOVEP.w.json.bin` | MOVEP.w | 2500 | 644 | 1856 |
| `v1/MOVEfromSR.json.bin` | MOVEfromSR | 2500 | 389 | 2111 |
| `v1/MOVEfromUSP.json.bin` | MOVEfromUSP | 2500 | 666 | 1834 |
| `v1/MOVEtoCCR.json.bin` | MOVEtoCCR | 2500 | 402 | 2098 |
| `v1/MOVEtoSR.json.bin` | MOVEtoSR | 2500 | 90 | 2410 |
| `v1/MOVEtoUSP.json.bin` | MOVEtoUSP | 2500 | 662 | 1838 |
| `v1/MULS.json.bin` | MULS | 2500 | 398 | 2102 |
| `v1/MULU.json.bin` | MULU | 2500 | 403 | 2097 |
| `v1/NBCD.json.bin` | NBCD | 2500 | 624 | 1876 |
| `v1/NEG.b.json.bin` | NEG | 2500 | 605 | 1895 |
| `v1/NEG.l.json.bin` | NEG | 2500 | 398 | 2102 |
| `v1/NEG.w.json.bin` | NEG | 2500 | 340 | 2160 |
| `v1/NEGX.b.json.bin` | NEGX.b | 2500 | 629 | 1871 |
| `v1/NEGX.l.json.bin` | NEGX.l | 2500 | 359 | 2141 |
| `v1/NEGX.w.json.bin` | NEGX.w | 2500 | 377 | 2123 |
| `v1/NOP.json.bin` | NOP | 2500 | 673 | 1827 |
| `v1/NOT.b.json.bin` | NOT | 2500 | 612 | 1888 |
| `v1/NOT.l.json.bin` | NOT | 2500 | 359 | 2141 |
| `v1/NOT.w.json.bin` | NOT | 2500 | 355 | 2145 |
| `v1/OR.b.json.bin` | OR | 2339 | 553 | 1786 |
| `v1/OR.b.json.bin` | ORI | 161 | 49 | 112 |
| `v1/OR.l.json.bin` | OR | 2340 | 338 | 2002 |
| `v1/OR.l.json.bin` | ORI | 160 | 21 | 139 |
| `v1/OR.w.json.bin` | OR | 2351 | 334 | 2017 |
| `v1/OR.w.json.bin` | ORI | 149 | 19 | 130 |
| `v1/ORItoCCR.json.bin` | ORItoCCR | 2500 | 609 | 1891 |
| `v1/ORItoSR.json.bin` | ORItoSR | 2500 | 320 | 2180 |
| `v1/PEA.json.bin` | PEA | 2500 | 666 | 1834 |
| `v1/RESET.json.bin` | RESET | 2500 | 616 | 1884 |
| `v1/ROL.b.json.bin` | ROL | 2500 | 632 | 1868 |
| `v1/ROL.l.json.bin` | ROL | 2500 | 620 | 1880 |
| `v1/ROL.w.json.bin` | ROL | 1902 | 480 | 1422 |
| `v1/ROL.w.json.bin` | ROL.mem | 598 | 70 | 528 |
| `v1/ROR.b.json.bin` | ROR | 2500 | 670 | 1830 |
| `v1/ROR.l.json.bin` | ROR | 2500 | 616 | 1884 |
| `v1/ROR.w.json.bin` | ROR | 1866 | 466 | 1400 |
| `v1/ROR.w.json.bin` | ROR.mem | 634 | 87 | 547 |
| `v1/ROXL.b.json.bin` | ROXL | 2500 | 631 | 1869 |
| `v1/ROXL.l.json.bin` | ROXL | 2500 | 638 | 1862 |
| `v1/ROXL.w.json.bin` | ROXL | 1899 | 476 | 1423 |
| `v1/ROXL.w.json.bin` | ROXL.mem | 601 | 81 | 520 |
| `v1/ROXR.b.json.bin` | ROXR | 2500 | 618 | 1882 |
| `v1/ROXR.l.json.bin` | ROXR | 2500 | 609 | 1891 |
| `v1/ROXR.w.json.bin` | ROXR | 1916 | 477 | 1439 |
| `v1/ROXR.w.json.bin` | ROXR.mem | 584 | 74 | 510 |
| `v1/RTE.json.bin` | RTE | 2500 | 84 | 2416 |
| `v1/RTR.json.bin` | RTR | 2500 | 337 | 2163 |
| `v1/RTS.json.bin` | RTS | 2500 | 298 | 2202 |
| `v1/SBCD.json.bin` | SBCD.mem | 1270 | 317 | 953 |
| `v1/SBCD.json.bin` | SBCD.reg | 1230 | 295 | 935 |
| `v1/STOP.json.bin` | STOP | 2500 | 162 | 2338 |
| `v1/SUB.b.json.bin` | SUB | 1567 | 382 | 1185 |
| `v1/SUB.b.json.bin` | SUBI | 122 | 26 | 96 |
| `v1/SUB.b.json.bin` | SUBQ | 811 | 189 | 622 |
| `v1/SUB.l.json.bin` | SUB | 1527 | 234 | 1293 |
| `v1/SUB.l.json.bin` | SUBI | 115 | 17 | 98 |
| `v1/SUB.l.json.bin` | SUBQ | 858 | 157 | 701 |
| `v1/SUB.w.json.bin` | SUB | 1514 | 242 | 1272 |
| `v1/SUB.w.json.bin` | SUBI | 100 | 13 | 87 |
| `v1/SUB.w.json.bin` | SUBQ | 886 | 162 | 724 |
| `v1/SUBA.l.json.bin` | SUBA | 2500 | 408 | 2092 |
| `v1/SUBA.w.json.bin` | SUBA | 2500 | 417 | 2083 |
| `v1/SUBX.b.json.bin` | SUBX.mem | 1245 | 279 | 966 |
| `v1/SUBX.b.json.bin` | SUBX.reg | 1255 | 0 | 1255 |
| `v1/SUBX.l.json.bin` | SUBX.mem | 1235 | 109 | 1126 |
| `v1/SUBX.l.json.bin` | SUBX.reg | 1265 | 0 | 1265 |
| `v1/SUBX.w.json.bin` | SUBX.mem | 1298 | 112 | 1186 |
| `v1/SUBX.w.json.bin` | SUBX.reg | 1202 | 0 | 1202 |
| `v1/SWAP.json.bin` | SWAP | 2500 | 631 | 1869 |
| `v1/Scc.json.bin` | Scc.mem | 2096 | 547 | 1549 |
| `v1/Scc.json.bin` | Scc.reg | 404 | 92 | 312 |
| `v1/TAS.json.bin` | TAS | 2500 | 616 | 1884 |
| `v1/TRAP.json.bin` | TRAP | 2500 | 651 | 1849 |
| `v1/TRAPV.json.bin` | TRAPV | 2500 | 339 | 2161 |
| `v1/TST.b.json.bin` | TST | 2500 | 646 | 1854 |
| `v1/TST.l.json.bin` | TST | 2500 | 363 | 2137 |
| `v1/TST.w.json.bin` | TST | 2500 | 391 | 2109 |
| `v1/UNLINK.json.bin` | UNLINK | 2190 | 275 | 1915 |
| `v1/UNLINK.json.bin` | UNLINK.A7 | 310 | 76 | 234 |
<!-- forms:end -->

## Adapter scope

Upstream PC is the next-prefetch address, four bytes beyond the executing opcode
word. The instruction stream starts at `PC - 4`: the opcode, then the extension
words. The adapter (`cpu_vectors.c`, stdin protocol v4) places the vector's
initial RAM bytes in a private `GW_TEST_HOOKS` sparse-memory overlay that replaces
ROM/RAM/device decode for the run, so the original bus addresses are used
unchanged and no relocation is needed. Its first output line is the `v4` banner and
each result line is `<index> <observed_clocks> <verdict>`; observed clocks are read
from the core's tick counter, never charged by the adapter. Each input record
carries the family's `defined_ccr` mask after the final PC. The mask is the
comparison boundary: only SR bits it sets are compared, and a difference confined
to the masked-out bits is reported as `PASS undefined-bit` - its own counted
divergence class that never changes a semantic status. It seeds D0-D7, A0-A6,
USP, SSP/A7, SR and PC through the private seam, executes the production
`gw_cpu_step` once, then compares those registers including USP, SR, PC (final minus
four), the defined SR bits and memory. A read of an address the
vector did not list is reported as `unlisted memory read`, distinct from a mismatch.
Memory comparison covers every final byte the oracle lists, plus any byte the core
touched outside that list (which must equal its initial value). Upstream lists
whole words, so the untouched partner of a byte write is excluded unless it was
initially listed. Vector transactions `r`, `w`, `n`, `re` and `we` are handled; an
unhandled `t` transaction fails closed with an error naming its source and index.

Runner results: `PASS`, `PASS undefined-bit`, `STOPPED`, `register mismatch`,
`memory mismatch`, `unlisted memory read`, `UNSUPPORTED instruction`,
`UNSUPPORTED address`, `UNSUPPORTED state`. `GW_STOP_CPU_STOPPED` maps to a `STOPPED` completion judged by
the same register, USP, SR, PC and memory comparisons as `PASS`, so STOP records no
longer surface as a mismatch. The overlay and the vector tests exist only in hooks
builds; hooks-off builds register `cpu_overlay_absent`, which fails if the core
library contains any `gw_test_memory` symbol.

The core has no separate user stack model, so USP is seeded from the vector's
initial state and its final value is compared like every other register.
Prefetch queues, bus-cycle order, interrupt behavior and cycle counts are
**unchecked**, not passing evidence. CLR's read-before-write cycle is
not modeled.

## Reproduce

Tests require Python 3.8+ standard library and the native C runner. Core-only
`BUILD_TESTING=OFF` configure/build/install requires neither Python nor downloads.

```sh
cmake --build build/phase2
ctest --test-dir build/phase2 -R cpu_vectors --output-on-failure
python3 tests/vectors/run_vectors.py --runner build/phase2/tests/vectors/cpu_vector_runner --report build/vector-selected.json
python3 tests/vectors/run_vectors.py --runner build/phase2/tests/vectors/cpu_vector_runner --full --corpus-dir build/vector-corpus --fetch --report build/vector-full.json
```

The last command is the broader scheduled lane input. Explicit
`--fetch` downloads only the pinned immutable source files, verifies size/hash before
saving, and uses no credentials. Omit `--fetch` to replay a verified local cache
offline. Full runs also compare the checked-in subset to the decoded originals.
Missing/corrupt data, wrong denominators or runner failures exit as infrastructure
errors; semantic failures exit nonzero with the failing identity. Unsupported
states remain visible and never count as passing tests.

`cpu_vectors_negative_control` changes one expected D0 after checking fixture
identity and requires the specific `register mismatch` observation. A crash or
unrelated nonzero exit cannot satisfy it. This is a test of the comparator, not
a passing CPU vector result.
