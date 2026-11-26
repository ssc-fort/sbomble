## reproducibility — whether each dependency was rebuilt and reproduced

An analysis plugin that reports, for each component, whether
[Reproducible Central](https://github.com/jvm-repo-rebuild/reproducible-central) has rebuilt it from
source, and whether the rebuild is identical to the artifact that was published. The data comes from
the reproducible-central provider. The severities are this analysis's.

A rebuild that does not match the published artifact is a reason to look closer, not proof of
tampering: the build environment often differs.

`ReproducibilityAnalysis`, id `reproducibility`, name `Reproducibility`.

Needs the `reproducible-central` data provider.

Form options: `{ "includeTests": false }`.

### Input

The components of `Sbom.getImportedComponents()`, skipping duplicates, placeholders and test
components unless `includeTests` is set. From each, the id, the name and the version. Everything
reported comes from the provider, which is asked with the component's id.

| key | what it is |
| --- | --- |
| `attempted` | whether a rebuild of this version was compared with the published artifact. Always there |
| `succeeded` | whether the rebuild reproduced it. Only where `attempted` is true |
| `file` | the artifact's main file, e.g. `gson-2.13.0.jar` |
| `record` | the path of the comparison record (`.buildcompare`) in Reproducible Central |
| `note` | why the id could not be looked up. Only where it could not |
| `sbomble.source.url`, `sbomble.source.version` | the repository and the commit the provider's index was built from |

### Packages that are not Maven

Reproducible Central only rebuilds Maven artifacts. Any other id is answered with `attempted: false`
and a `note` saying why: another purl type, a purl without a version, or an id that is not a purl.
The analysis reports these as `not-checked`, with the note as the reason.

A Maven artifact version Reproducible Central has not rebuilt is also `attempted: false`, without a
note. It is reported as `not-checked` with the reason "Reproducible Central has not rebuilt this
version".

### Findings

One finding per component.

| kind | when | severity |
| --- | --- | --- |
| `not-reproduced` | `attempted` and not `succeeded`. `values` carry `file` and `record` | `WARN` |
| `reproduced` | `attempted` and `succeeded`. `values` carry `file` and `record` | `INFO` |
| `not-checked` | not `attempted`, or the lookup failed. `values` carry `reason` | `INFO` |

`record` is a link to the comparison record at the commit the provider's index was built from:
`<sbomble.source.url>/blob/<sbomble.source.version>/<record>`. Where the provider does not give the
repository and commit, it is the record's path.

A component that was not rebuilt is not a problem: it says nothing either way about whether it would
reproduce.

A lookup that fails for one component, with an unexpected error, is reported as `not-checked`. A
provider that says it is unavailable (`ServiceUnavailableException`) fails the whole run, as in
`project-health`: the provider has no network and no cache, so this means its bundled index is missing
or broken, and that is the same for every component.

The tables are in the order `not-reproduced`, `reproduced`, `not-checked`. The summary counts the
components of each kind.

### Limits

- only Maven artifacts are covered, because only they are rebuilt by Reproducible Central
- the comparison is per artifact. Other modules of the same release do not count, as the provider
  decides it
- the hash of the published file is not compared with the document's hashes
- the provider's index is as fresh as its last build (`fetch-data.py`)
