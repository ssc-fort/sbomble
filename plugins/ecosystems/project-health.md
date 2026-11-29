## project-health — how maintained each dependency looks

An analysis plugin that reports how maintained each dependency looks: when it last released, how
long it has existed, how much depends on it, whether anyone maintains it, and what advisories are
against it. The metrics come from the ecosyste.ms provider. The thresholds and severities are this
analysis's.

It reports which dependencies are a risk to keep. Which are out of date is `upgradeability`.

`ProjectHealthAnalysis`, id `project-health`, name `Project Health`.

Needs the `ecosystems` data provider.

Form options:

```json
{
  "includeTests": false,
  "staleAfterMonths": 18
}
```

`staleAfterMonths` is how long without a release counts as stale. Minimum 1, default 18.

### Input

The components of `Sbom.getImportedComponents()`, skipping duplicates, placeholders and test
components unless `includeTests` is set. From each, the id and the name. Everything reported comes
from the provider.

| key | what it is |
| --- | --- |
| `latest_release_published_at` | when it last released, ISO-8601 |
| `first_release_published_at` | when it first released |
| `versions_count` | how many releases it has |
| `maintainers` | the named maintainer accounts, or `n/a` |
| `dependent_repos_count`, `dependent_packages_count` | how much depends on it |
| `stargazers_count` | stars, copied up by the provider from `repo_metadata` |
| `advisories` | the advisories against the package (all versions) |
| `repo_metadata.archived` | whether the repository is archived |

`archived` is read from `repo_metadata`. The provider copies up only `stargazers_count`,
`forks_count`, `open_issues_count` and `subscribers_count`.

### No record

Instead of a package record, the provider can answer:

- nothing matched (`status` is `could not be matched...`)
- several packages matched (`candidates`)
- the request failed (`api-error`)

Each has its own wording in the finding. A failed lookup can be retried.

A real record also has a `status` key, usually null. So the value of `status` says there is no
record, not the key.

### Maintainers

`maintainers` is `n/a` for registries that publish by signature, not by named account (e.g. maven,
go, actions). The reason is in `maintainers.note`. `unmaintained` is not reported for these. For a
maven document it never fires.

An empty list is different: the registry has maintainer accounts and names none for this package.

### Advisories

ecosyste.ms advisories are attached to the package, not to a version range. For example,
`log4j-core 2.23.1` carries twelve, including Log4Shell and two Log4j 1.x advisories. The document's
own vulnerability list names the four that apply to 2.23.1.

So the count measures the project's security history. What applies to the declared version is in
the document's `vulnerabilities`, which the server already reports. The kind is
`package-advisories` and the severity `INFO`.

### Findings

One `health` finding per component, plus a finding for each threshold it crosses.

| kind | when | severity |
| --- | --- | --- |
| `stale` | no release in `staleAfterMonths` months. `values` carry `lastRelease` | `WARN` |
| `archived-repository` | `repo_metadata.archived` is true | `WARN` |
| `unmaintained` | the registry has maintainer accounts and names none | `WARN` |
| `package-advisories` | the package has advisories. `values` carry `advisories` | `INFO` |
| `unknown-upstream` | the provider has no record for it. No `values` | `INFO` |
| `health` | the metrics | none |

`health` values are `lastRelease`, `monthsSince`, `firstRelease`, `releases`, `maintainers`,
`dependentRepos`, `dependentPackages`, `stars` and `advisories`. Each is `unknown` where the record
does not have it. `health` is the last table in the report.

The summary counts the problem findings, not `health`.

### Limits

- the metrics are reported as they are. 
- the repository is not read. Commit frequency, open issue age and release cadence are not in the
  provider's answer
- popularity is not used. `stale` is based on the release date only
- whether an advisory applies to the declared version is not checked. See *Advisories*
- funding is not reported. `funding_links` is in the ecosyste.ms API docs.
