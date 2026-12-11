# Steam Deck setup: RetroArch Flatpak and ES-DE

Phase 9's current software scope is the installed macOS RetroArch desktop app and an admitted public fixture. A GUI route loaded the exact local module and fixture, and Return cleared the title stripe; the expected Right-driven green marker was not observed, and a clean relaunch was not established. This is not a Steam Deck acceptance result. `DECK-01` is deferred beyond v0.3.0. SteamOS and Flatpak access, ES-DE resolution, physical controls, display, audible output, latency, and clean close/relaunch on a Deck are all unknown. The instructions below preserve the planned Linux adoption procedure; static XML and documentation checks do not establish target behavior.

The desktop evidence record is [`phase9-retroarch-desktop.json`](../evidence/phase9-retroarch-desktop.json). Its overall status and route remain `unknown`; it records the observed Start transition and the failed Right-marker checkpoint. The companion callback route passes separately and does not establish RetroArch output. The local macOS module is not a published release. The v0.3.0 release assets below remain the Linux x86_64 package with their original source and attestation identities.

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

The selected release for this checklist is [v0.3.0](https://github.com/szTheory/genewhip/releases/tag/v0.3.0), qualified from source `a15194ed9c6f49dc3c2432c095117f91a6fe1d54`. Download the complete release asset set into one directory so the checksum manifest can validate every file:

```sh
gh release download v0.3.0 --repo szTheory/genewhip --dir genewhip-v0.3.0
cd genewhip-v0.3.0
sha256sum --check SHA256SUMS
```

A matching checksum establishes byte consistency, but does not establish artifact origin. Verify the two subjects covered by the source-bound package attestation:

```sh
gh attestation verify genewhip-0.3.0-linux-x86_64-libretro.tar.gz \
  --repo szTheory/genewhip \
  --signer-workflow szTheory/genewhip/.github/workflows/ci.yml \
  --source-digest a15194ed9c6f49dc3c2432c095117f91a6fe1d54 \
  --format=json
```

```sh
gh attestation verify inventory.json \
  --repo szTheory/genewhip \
  --signer-workflow szTheory/genewhip/.github/workflows/ci.yml \
  --source-digest a15194ed9c6f49dc3c2432c095117f91a6fe1d54 \
  --format=json
```

Review both JSON results: they must identify the expected Genewhip repository, `.github/workflows/ci.yml`, the source revision above, and the successful source run/attempt. The archive digest must match the release asset; `inventory.json` binds the checksum sidecars and qualification receipt. The server currently reports this release as mutable and `gh release verify v0.3.0` found no release-tag attestation. Do not treat that command as package verification; the two artifact attestations above are the package-origin checks.

Extract the verified archive. It contains `genewhip_libretro.so` and the matching `genewhip_libretro.info`. Keep the pair from the same archive.

## Install in RetroArch

1. In Steam Deck Desktop Mode, install RetroArch from Discover. Record the RetroArch and Flatpak versions if you are collecting an observation.
2. Open RetroArch and use **Settings → Directory → Cores** and **Settings → Directory → Core Info** to see the configured writable directories. These configured values are authoritative; Flatpak locations differ from native installations and can vary by configuration.
3. Copy `genewhip_libretro.so` to the configured Cores directory and `genewhip_libretro.info` to Core Info. Restart RetroArch.
4. To launch from the interface, choose **Load Core → Genewhip**, then **Load Content** and select a user-owned `.bin` or `.gen` file.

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

## Add an ES-DE custom system

The complete custom entry is [packaging/libretro/es_systems.xml](../packaging/libretro/es_systems.xml). Copy its `<system>` element into `~/ES-DE/custom_systems/es_systems.xml`, creating the directory if needed. Do not edit ES-DE's bundled system file. This adds a uniquely named Genewhip system and accepts only `.bin` and `.gen`, matching the core metadata.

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
