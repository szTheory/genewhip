# Steam Deck setup: RetroArch Flatpak and ES-DE

The current release checklist targets [v0.4.0](https://github.com/szTheory/genewhip/releases/tag/v0.4.0), whose Linux x86_64 core carries the admitted battery-save and Sega mapper capabilities. The historical Phase 9 software scope is the installed macOS RetroArch desktop app and an admitted public fixture. A GUI route loaded the exact local module and fixture, and Return cleared the title stripe; the expected Right-driven green marker was not observed, and a clean relaunch was not established. This is not a Steam Deck acceptance result. `DECK-01` is deferred beyond v0.4.0. SteamOS and Flatpak access, ES-DE resolution, physical controls, display, audible output, latency, and clean close/relaunch on a Deck are all unknown. The instructions below preserve the planned Linux adoption procedure; static XML and documentation checks do not establish target behavior.

The desktop evidence record is [`phase9-retroarch-desktop.json`](../evidence/phase9-retroarch-desktop.json). Its overall status and route remain `unknown`; it records the observed Start transition and the failed Right-marker checkpoint. The companion callback route passes separately and does not establish RetroArch output. The local macOS module is not a published release. The v0.4.0 release assets below are the Linux x86_64 core, macOS arm64 SDK and macOS arm64 Desktop archives with their original source and attestation identities.

The later Plan 09-23 admission query ended before any new fixture launch because
it could not identify the executable path of a process observed as non-zombie.
This does not establish RetroArch absence or change the earlier consumed-claim,
unknown-launch, and unknown-cleanup record. See the [successor result](../.planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-23-RESULT.json).

Later private-copy desktop attempts launched the owned application but did not
produce complete fixture-progress or normal-close/relaunch receipts. The exact
owned apps were separately closed and observed absent; those cleanup observations
do not establish the missing acceptance result. Native acceptance testing is
paused while the capture-setup hang and failed deadline unwind are unresolved.
See the [current desktop result](../.planning/phases/GW-09-steam-deck-prerelease-and-measured-delivery/09-26-RESULT.json).
The qualified release and adoption instructions below retain their original scope.

## Verify the downloaded release

The selected release for this checklist is [v0.4.0](https://github.com/szTheory/genewhip/releases/tag/v0.4.0), qualified from source `089ee7caddb5231df26bae07ba3a0513c9785652`. Download the complete eleven-asset set into one directory so the checksum manifest can validate every file:

```sh
gh release download v0.4.0 --repo szTheory/genewhip --dir genewhip-v0.4.0
cd genewhip-v0.4.0
sha256sum --check SHA256SUMS
```

A matching checksum establishes byte consistency, but does not establish artifact origin. Verify the three archive subjects and the inventory covered by the source-bound package attestation:

```sh
for asset in \
  genewhip-0.4.0-linux-x86_64-libretro.tar.gz \
  genewhip-0.4.0-playable-preview-macos-arm64.tar.gz \
  genewhip-0.4.0-sdk-diagnostic-darwin-arm64.tar.gz \
  inventory.json; do
  gh attestation verify "$asset" \
    --repo szTheory/genewhip \
    --signer-workflow szTheory/genewhip/.github/workflows/ci.yml \
    --source-digest 089ee7caddb5231df26bae07ba3a0513c9785652 \
    --format=json
done
```

Review each JSON result: it must identify the expected Genewhip repository, `.github/workflows/ci.yml`, the source revision above, and the successful source run/attempt. Each archive digest must match `SHA256SUMS`; `inventory.json` binds the checksum sidecars and qualification receipts. The release is unsigned and unnotarized and should be treated as mutable unless GitHub reports otherwise. `gh release verify v0.4.0` is not a substitute for the artifact attestations above.

Extract the verified Linux archive. It contains `genewhip_libretro.so` and the matching `genewhip_libretro.info`; the module reports version 0.4.0. Keep the pair from the same archive.

## Install in RetroArch

1. In Steam Deck Desktop Mode, install RetroArch from Discover. Record the RetroArch and Flatpak versions if you are collecting an observation.
2. Open RetroArch and use **Settings → Directory → Cores** and **Settings → Directory → Core Info** to see the configured writable directories. These configured values are authoritative; Flatpak locations differ from native installations and can vary by configuration.
3. Copy `genewhip_libretro.so` to the configured Cores directory and `genewhip_libretro.info` to Core Info. Restart RetroArch.
4. To launch from the interface, choose **Load Core → Genewhip**, then **Load Content** and select a user-owned `.bin`, `.gen`, `.md`, `.smd` or `.mdx` file. An archive may be selected too: the frontend extracts one member and passes the extracted bytes to the core. A zipped `.smd` is therefore extracted by RetroArch; neither the core nor the desktop runner opens archives itself.

For a direct command-line launch, replace the placeholders with the paths reported by RetroArch and a content path visible to its Flatpak sandbox. Quote each path as one shell argument:

```sh
flatpak run org.libretro.RetroArch -L "<configured-core-dir>/genewhip_libretro.so" "<accessible-content-dir>/<user-owned-game>.bin"
```

Keep the game in a directory RetroArch can already access when possible. If it cannot see the selected game, grant access only to that directory, read-only, and remove that same override when finished. Use the actual absolute directory as one argument; do not grant the whole home directory or host filesystem, and do not modify SteamOS's read-only system image:

```sh
flatpak override --user --filesystem="/path/to/selected/games:ro" org.libretro.RetroArch
flatpak override --user --nofilesystem="/path/to/selected/games" org.libretro.RetroArch
```

The second command removes only the matching user override. Inspect the path carefully before applying it. Paths with spaces should remain one quoted argument.

## Play the admitted save and mapper fixtures

The admitted `genewhip-battery-save-v1` and `genewhip-sega-mapper-v1` fixtures ship in the macOS Desktop archive from the same eleven-asset download. The Linux core archive does not carry them, so extract `share/genewhip/fixtures/battery-save-v1/save.bin` and `share/genewhip/fixtures/sega-mapper-v1/mapper.bin` from `genewhip-0.4.0-playable-preview-macos-arm64.tar.gz`, or use the copies from an independently verified checkout. Both are lawful MIT fixtures with their notices; do not substitute private or commercial ROMs.

### Save continuation

1. In RetroArch, set a writable **Save RAM** directory and a nonzero autosave interval. The v0.4.0 core exposes save memory through `RETRO_MEMORY_SAVE_RAM` only for content with the exact `RA/E0/20/0x00200000/0x00201fff` header, which `save.bin` carries.
2. Load `save.bin` with the v0.4.0 core and run at least eight fields. The fixture writes the documented 8 KiB SRAM window.
3. Close RetroArch cleanly so it flushes the `.srm`, then relaunch the same content. The core pushes the saved mirror into the machine before the next run, so the fixture reads the prior value and branches to the continued field-7 image.
4. Compare the fresh and continued field-7 images. The fresh image is red and the continued image is green in the authored oracle; a byte-identical image means the continuation did not occur.

On a macOS arm64 host with the downloaded Desktop archive, the exact packaged-runner check is:

```sh
tar -xzf genewhip-0.4.0-playable-preview-macos-arm64.tar.gz
cd genewhip-0.4.0-playable-preview-macos-arm64
mkdir -p scratch/fields scratch/fields-continued
./bin/gw_headless share/genewhip/fixtures/battery-save-v1/save.bin \
  --fields 8 --save-profile sram-8k --save scratch/save.gwsave \
  --dump-fields scratch/fields --peek 0x00FF0010 2
./bin/gw_headless share/genewhip/fixtures/battery-save-v1/save.bin \
  --fields 8 --save-profile sram-8k --save scratch/save.gwsave \
  --dump-fields scratch/fields-continued --peek 0x00FF0010 2
shasum -a 256 scratch/fields/field-7.bin scratch/fields-continued/field-7.bin
```

The fresh field-7 dump is `37a41de5b2c8ae387f5bcf08a2d21c334ebbf40956e139b80bb7b8ccc68bf788`; the continued dump is `6465ec8e3e0cf54da4450e09537ace89fe4ffe39de26dc2362fe63bfcd2064c1`; the SRAM word moves from 1 to 2.

### Mapper page holds

1. Load `mapper.bin` with the v0.4.0 core and let it run past field 3 (page 0) and field 11 (page 1). The fixture selects banks from its own code; no input is required.
2. Observe the backdrop change between the two page holds. This is a page-0/page-1 difference on the authored fixture, not a retail-cartridge or broad mapper-compatibility claim.

On a macOS arm64 host with the downloaded Desktop archive:

```sh
mkdir -p scratch/page0 scratch/page1
./bin/gw_headless share/genewhip/fixtures/sega-mapper-v1/mapper.bin \
  --fields 4 --mapper sega --dump-fields scratch/page0 --peek 0x00FF0010 2
./bin/gw_headless share/genewhip/fixtures/sega-mapper-v1/mapper.bin \
  --fields 12 --mapper sega --dump-fields scratch/page1 --peek 0x00FF0010 2
./bin/genewhip-desktop --fields 16 --mapper sega --print-field-hashes \
  share/genewhip/fixtures/sega-mapper-v1/mapper.bin
```

Page-0 field-3 is `1a63da8d27df2325`; page-1 field-11 is `52c9c7610f156325`. The `--mapper none` control stops unsupported at `0xA130F3` instead of executing wrong bank content.

These are bounded fixture checks. The macOS Desktop run is not Steam Deck evidence, and neither check establishes physical Deck behavior, whole-game completion, or broad compatibility.

## Add an ES-DE custom system

The complete custom entry is [packaging/libretro/es_systems.xml](../packaging/libretro/es_systems.xml). Copy its `<system>` element into `~/ES-DE/custom_systems/es_systems.xml`, creating the directory if needed. Do not edit ES-DE's bundled system file. This adds a uniquely named Genewhip system and accepts `.bin`, `.gen`, `.md`, `.smd` and `.mdx`, matching the core metadata.

The launch command uses ES-DE's documented `%EMULATOR_RETROARCH%`, `%CORE_RETROARCH%`, and `%ROM%` variables. In ES-DE's emulator settings, choose the RetroArch Flatpak installation and the `genewhip_libretro` core for this system. Confirm that its selected emulator resolves to the Flatpak app, not a separately installed native RetroArch. The XML variable contract and syntax follow ES-DE's current Linux system definitions; the actual Flatpak executable and core find-rule resolution must be checked with the installed ES-DE version on the Deck.

Ensure the game directory is visible to both ES-DE and RetroArch. If the RetroArch Flatpak cannot read it, use only the selected-directory read-only override above. Do not add a broad permission for ES-DE or RetroArch. Restart ES-DE, refresh the game list, and launch the custom Genewhip entry. A static XML check cannot prove that a particular ES-DE build resolves the Flatpak path.

## Deferred physical Deck outcomes

`DECK-01` remains future work. The project has no lawful game copy to distribute. The historical selected route was a personally supplied lawful no-SRAM copy of **RECURSION94**; the Phase 8 authored fixture is not a substitute for that physical route. Its availability and all physical outcomes remain unknown. Keep game bytes, checksums/fingerprints, save data, personal account details, and local paths private.

When a separately authorized Deck phase is started, use the [Deck evidence record template](../evidence/phase9-deck-route.json), already bound to the exact v0.3.0 archive/core and accepted route-map digests. Record direct RetroArch and ES-DE outcomes separately. For each path, record controls, visible progress, continuous audio, clean close, and relaunch as `pass`, `fail`, or `unknown`; keep observations free of private paths and content.

For the RECURSION94 route, follow the accepted source input mapping: press Start to enter the run, then use the defined Right action to advance through the route. Look for the bounded source-defined **40-field start-move marker checkpoint** documented in the route map; do not require frame-exact manual presses or infer that a manual observation reproduces the automated route. Observe output, close the core cleanly, and relaunch it once through each launch path. Record unknown when the game or observation cannot establish a result. A schema validator checks record shape and identity only; it cannot establish that an observation occurred or that an outcome is true.

There has been no physical observation of the Deck. Static documentation, XML, and evidence-contract checks do not establish device behavior, the availability of a lawful game copy, or DECK-01 acceptance.

## Upstream setup references

- [RetroArch core installation](https://docs.libretro.com/guides/download-cores/) and [directory configuration](https://docs.libretro.com/guides/change-directories/)
- [RetroArch command-line guide](https://docs.libretro.com/guides/cli-intro/)
- [ES-DE installation and custom systems](https://gitlab.com/es-de/emulationstation-de/-/blob/master/INSTALL.md) and [Linux system definitions](https://gitlab.com/es-de/emulationstation-de/-/blob/master/resources/systems/linux/es_systems.xml)
- [Flatpak sandbox permissions](https://docs.flatpak.org/en/latest/sandbox-permissions.html)
