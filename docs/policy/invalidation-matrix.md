# Invalidation matrix

A boot-check record or observation is bound to the exact identities that
produced it. When one of those identities changes, the affected records stop
proving anything about the new build until they are re-run. This document fixes
which change invalidates what, and what re-run is required.

## Change classes

| IM | What changes | What it invalidates | Required re-run |
|---|---|---|---|
| IM-1 | Core source under `src/`, the public header `include/genewhip/genewhip.h`, or `GW_API_VERSION` | Every observation and boot-check record | Rebuild and re-run every admitted record |
| IM-2 | A fixture source, cartridge or digest | That fixture's records | Reprofile and re-run that fixture |
| IM-3 | A profile, input program, setting or host | The records using the affected identity | Re-run the affected records |
| IM-4 | A build identity or source revision | Every record bound to that identity | Re-run against the new identity |
| IM-5 | A schema or validator | Every stored record | Revalidate all stored records |
| IM-6 | A policy clause | Every disposition that cites the clause | Re-review the affected dispositions |

### IM-1 — Core or API change

A change to core source, the public API header or the API version invalidates
every observation and boot-check record. The execution model, the observation
fields or the type contract may all have moved. All admitted records are rebuilt
and re-run against the new build.

### IM-2 — Fixture change

A change to a fixture's authored source, its assembled cartridge or its digest
invalidates that fixture's records, because the input the record was bound to no
longer exists. The fixture is rebuilt reproducibly, its digest updated, and its
records re-run.

### IM-3 — Profile, input, settings or host change

A change to a profile, an input program, a runtime setting or the host identity
invalidates the records that used the affected identity. Unaffected records keep
their binding.

### IM-4 — Build or revision change

A change to a build identity or source revision invalidates every record bound
to that identity. A record never carries forward across a rebuild by name alone;
it is bound to the exact identity it ran against.

### IM-5 — Schema or validator change

A change to the boot-check schema or its validator requires revalidation of all
stored records. A record that no longer validates is quarantined, not silently
kept.

### IM-6 — Policy clause change

A change to a policy clause requires re-review of every disposition that cites
it. A disposition that depended on the superseded text is reassessed against the
new clause and recorded with the superseding clause ID.
