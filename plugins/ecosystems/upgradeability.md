## upgradeability — how far behind each dependency is

An analysis plugin that reports how far behind each dependency is. It compares the version the
document declares with the latest release upstream, and reports the size of the jump (major, minor
or patch), not the number of releases missed.

`UpgradeabilityAnalysis`, id `upgradeability`, name `Upgradeability Effort`.

Needs the `ecosystems` data provider.

Form options:

```json
{
  "includeTests": false,
  "reportCurrent": false
}
```

### Input

The components of `Sbom.getImportedComponents()`, skipping duplicates, placeholders and test
components unless `includeTests` is set. From each, the version and the id.

The id is sent to the provider. One field of the answer is used: `latest_release_number`.

The dependency graph, licences and vulnerabilities are not read.

### Comparing versions

Only the leading numbers of a version are compared: up to three, separated by dots. A missing part
is zero. The rest is ignored.

- `2.0.16` and `2.0.16-RC1` are the same release
- `2.17.2.jre8` is read as `2.17.2`, `33.3.0-jre` as `33.3.0`
- `1.07` is `1.7`, so it is one minor release behind `1.08`
- a version that does not start with a digit is `unparseable-version`

A version that is a date is read as a number. Maven publishes `commons-io 20030203.000550`, so
`commons-io 2.14.0` is reported as a major release behind a 2003 release.

### Findings

One finding per component. `nodes` is the component. `values` contain `declared` and, where known,
`latest`.

| kind | when | severity |
| --- | --- | --- |
| `major-behind` | the latest release has a greater major version | `WARN` |
| `minor-behind` | same major, greater minor | `INFO` |
| `patch-behind` | same major and minor, greater patch | `INFO` |
| `unknown-upstream` | no latest release to compare against | `INFO` |
| `unparseable-version` | one of the two versions is not a number | `WARN` |
| `current` | the declared version is the latest, or ahead of it | none |

The report has a table per kind, in this order. `current` is left out unless `reportCurrent` is
set.

`unknown-upstream` covers four cases, and the description says which:

- no package matched
- the lookup failed upstream
- the lookup matched several packages
- the package is known but has no release recorded


### Limits

- the number of releases between the two versions is not reported. `versions_count` is the total
  releases of the package, not the number since the declared one
- `major-behind` means the major number changed. No changelog is read, so it does not say what broke
- whether the upgrade is possible is not checked. 
- the document's vulnerabilities are not considered
