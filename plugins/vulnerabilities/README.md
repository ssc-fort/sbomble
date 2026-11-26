## sbomble plugin for GHSA advisory metadata

### About

This is a [sbomble](https://github.com/jensdietrich/sbomble) plugin that enriches a vulnerability with
advisory metadata from the [GitHub Advisory Database](https://github.com/github/advisory-database) (GHSA).

It implements the `io.sbomble.spi.VulnerabilityDataProvider` service: the id it is asked about is a CVE id
or an advisory id (see `io.sbomble.model.Vulnerability`). Both are answered:

- a `GHSA-...` id is an advisory's own id and is looked up directly;
- a `CVE-...` id is resolved through the advisories' `aliases` (where GHSA records the CVE a GHSA advisory
  corresponds to), using the bundled `cve2ghsa.tsv` index;
- anything else — a purl, a CPE, free text — is reported as *unmatched* rather than refused, the same way
  the ecosyste.ms plugin reports an id it cannot look up.

Unlike the [ecosyste.ms plugin](../ecosystems) this plugin uses **no network and no
cache**: every answer comes from a local copy of the advisory database that is bundled in the plugin's jar
and read from the classpath. The copy is produced by `build-or-refresh-ghsa.py` (the counterpart of
`fetch-data.py` in the ecosyste.ms plugin) and must be built before the plugin is built.

Only the curated **github-reviewed** advisories are bundled; the much larger set of unreviewed, automated
CVE mirrors is not.

### Building and Installing the Plugin

The bundled advisory copy and KEV catalog are large and regenerable, so they are **not committed**. Build
them first, then build the plugin:

```sh
python3 fetch-data.py                                     # clone/refresh the advisory database and the KEV catalog, and populate src/main/resources
cd ../.. && mvn -pl plugins/vulnerabilities -am package   # build the plugin jar, with both bundled
```

The plugin is a module of the sbomble build, so `mvn package` at the root of sbomble builds it too. Then
drop the resulting `plugins/vulnerabilities/target/sbomble-vulnerabilities-<version>.jar` into sbomble's
`ext/` folder, the same way as the other plugins.

If you build the plugin without running the script first, the plugin will refuse to start and log why — see
*The local advisory copy* below.

### The local advisory copy

`build-or-refresh-ghsa.py` uses only the Python standard library and needs `git` on the PATH. It:

1. clones the advisory database into `.ghsa` (a shallow, blobless, sparse clone of only
   `advisories/github-reviewed`, to keep the download small), or updates it if it is already there;
2. copies every `GHSA-....json` advisory **flat** into `src/main/resources/ghsa/` — the database's
   `year/month` folder structure is dropped, so the advisory for `GHSA-jfh8-c2jp-5v3q` is simply
   `ghsa/GHSA-jfh8-c2jp-5v3q.json`;
3. writes `src/main/resources/cve2ghsa.tsv`, a tab-separated CVE→GHSA index built from the advisories'
   `aliases`: each line is a CVE id followed by the GHSA ids that alias it (most CVEs have one; a CVE
   aliased by several advisories lists all of them);
4. writes `src/main/resources/ghsa.properties`, the build record read by the plugin (see below).

`.ghsa`, `src/main/resources/ghsa`, `src/main/resources/cve2ghsa.tsv` and `src/main/resources/ghsa.properties`
are all git-ignored.

Options:

```sh
python3 build-or-refresh-ghsa.py --offline   # skip the git clone/pull, rebuild resources from existing .ghsa
```

The plugin checks on startup (`GHSAVulnerabilityDataProvider#init`) that the `ghsa` directory, the
`cve2ghsa.tsv` index and the `ghsa.properties` build record are on its classpath. If any is missing it
throws a `ServiceUnavailableException` whose message tells you to run `build-or-refresh-ghsa.py` before
building the plugin — so a plugin built without the copy is caught at startup, not at the first query.

### Data Model

Every answer is a nested map (translated to JSON by sbomble). It begins with the `sbomble.source` meta
properties (below), followed by the advisory data. There are three shapes.

#### 1. A matched advisory

Where the id matched exactly one advisory — always the case for a GHSA id, and for a CVE aliased by a single
advisory — the advisory is returned **faithfully**: the whole GHSA/OSV JSON entry, with its keys, values and
nesting preserved exactly. Nothing is filtered or renamed. For example, `data("CVE-2021-44228")`:

```json
{
  "sbomble.source": "LOCAL GHSA DB",
  "sbomble.source.url": "https://github.com/github/advisory-database",
  "sbomble.source.version": "1cffb381571b702172a31eff57809b3d0fa1e13f",
  "sbomble.source.published": "2026-10-29T12:00:00+00:00",
  "schema_version": "1.4.0",
  "id": "GHSA-jfh8-c2jp-5v3q",
  "modified": "...",
  "published": "...",
  "aliases": ["CVE-2021-44228"],
  "summary": "...",
  "details": "...",
  "severity": [ { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/..." } ],
  "affected": [ ... ],
  "references": [ ... ],
  "database_specific": { "cwe_ids": ["CWE-502", "CWE-917", "CWE-20"], "severity": "CRITICAL", ... }
}
```

#### 2. An ambiguous CVE

Where a CVE is aliased by more than one advisory, the matches are offered as candidates, in the order the
index lists them:

```json
{
  "sbomble.source": "LOCAL GHSA DB",
  "sbomble.source.url": "...",
  "sbomble.source.version": "...",
  "sbomble.source.published": "...",
  "note": "the CVE is aliased by 2 advisories in the GHSA database. They are offered as candidates, in the order the index lists them.",
  "candidates": [ { "id": "GHSA-....", ... }, { "id": "GHSA-....", ... } ]
}
```

#### 3. An unmatched id

Where the database has no advisory for the id — an unknown CVE or GHSA id, or an id that is neither (a purl,
a CPE):

```json
{
  "sbomble.source": "LOCAL GHSA DB",
  "sbomble.source.url": "...",
  "sbomble.source.version": "...",
  "sbomble.source.published": "...",
  "status": "could not be matched to an advisory in the GHSA database"
}
```

#### The `sbomble.source` meta properties

Every answer begins with these, describing where it came from:

| property | meaning |
| --- | --- |
| `sbomble.source` | always `LOCAL GHSA DB` — the answer came from the bundled copy, no network was used |
| `sbomble.source.url` | the URL of the advisory database the copy was built from |
| `sbomble.source.version` | the git commit of the advisory database the copy was built from |
| `sbomble.source.published` | the timestamp of that commit |

The last three are read from `ghsa.properties`, which `build-or-refresh-ghsa.py` writes from the git state
of the `.ghsa` clone.

### Design notes

- **No network, no cache.** All data is local, so there is no API client, no SQLite driver, no in-memory
  cache, and no settings. Consequently the plugin jar bundles no third-party runtime dependency (the SPI,
  Jackson and SLF4J are all `provided` by the server), so there is no shade step — the jar carries only this
  plugin's classes and the bundled advisory resources.
- **Faithful passthrough.** An advisory is parsed into an ordered map and returned as-is. The plugin does
  not curate or reshape it, so the answer reflects exactly what GHSA publishes.
- **Flat copy keyed by id.** Advisories are copied flat and named by their GHSA id, so a GHSA lookup is a
  direct classpath read (`ghsa/GHSA-....json`) with no directory walk. CVEs are resolved through the small
  `cve2ghsa.tsv` index, held in memory.

### Common issues

- *The plugin logs "the GHSA database has not been built" and is unavailable.* Run
  `python3 build-or-refresh-ghsa.py`, then rebuild the plugin (`mvn -pl plugins/vulnerabilities -am
  package` at the root of sbomble). The script populates the
  `src/main/resources` files the plugin reads from its classpath.
- *`git is required but was not found on the PATH`.* `build-or-refresh-ghsa.py` clones the advisory database
  with git; install git (or run it where git is available) and try again.

---

## KEV exploitability data (second data provider)

This plugin also bundles a second `io.sbomble.spi.VulnerabilityDataProvider`,
`KEVVulnerabilityDataProvider`, which enriches a vulnerability with **exploitability** data from the
[CISA Known Exploited Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
— the list of vulnerabilities CISA records as being exploited in the wild. Both providers are registered in
`META-INF/services/io.sbomble.spi.VulnerabilityDataProvider`, so sbomble loads both.

The KEV catalog is keyed by CVE id. The provider answers both kinds of id:

- a `CVE-...` id is looked up directly — the KEV entry for that CVE, or *unmatched* where the CVE is not in
  the catalog;
- a `GHSA-...` advisory id is resolved to the CVE(s) it aliases through the shared CVE↔GHSA association
  **in reverse** (see *The shared `CVE2GHSA` mapping* below), and the KEV entries for those CVEs are
  returned. Where a GHSA advisory maps to several CVEs that each have KEV data, their entries are **merged
  into an array** (`note` + `candidates`, the same shape the GHSA provider uses for an ambiguous CVE);
- anything else — a purl, a CPE, free text — is reported as *unmatched*.

Like the GHSA provider there is **no network and no cache**: every answer comes from a local copy of the KEV
catalog bundled in the jar and read from the classpath. A KEV entry is returned **faithfully** — the whole
JSON entry, keys, values and nesting preserved.

### Building the KEV copy

The bundled KEV copy is large and regenerable, so it is **not committed**. Build it (alongside the GHSA
copy) before building the plugin:

```sh
python3 build-or-refresh-ghsa.py      # the advisory copy + the cve2ghsa.tsv index (used by both providers)
python3 build-or-refresh-kev.py       # download/refresh the KEV catalog into src/main/resources
cd ../.. && mvn -pl plugins/vulnerabilities -am package   # build the plugin jar, with both copies bundled
```

`build-or-refresh-kev.py` uses only the Python standard library (no `git` needed). It:

1. downloads the KEV catalog JSON from
   `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` into `.kev`
   (re-downloading if it is already there);
2. copies it into `src/main/resources/kev/known_exploited_vulnerabilities.json`;
3. writes `src/main/resources/kev.properties`, the build record read by the plugin.

`.kev`, `src/main/resources/kev` and `src/main/resources/kev.properties` are git-ignored.

```sh
python3 build-or-refresh-kev.py --offline   # skip the download, rebuild resources from the existing .kev
```

If the catalog is missing the properties the plugin reports (`catalogVersion` / `dateReleased`) — for
example after a CISA schema change — the script **fails with an error** naming what went missing, rather than
building the plugin against a catalog it cannot describe.

`KEVVulnerabilityDataProvider#init` checks the KEV catalog and `kev.properties` are on its classpath and
throws a `ServiceUnavailableException` telling you to run `build-or-refresh-kev.py` if either is missing. A
CVE query needs only the KEV copy; a GHSA query also needs the `cve2ghsa.tsv` index (from
`build-or-refresh-ghsa.py`) — where it has not been built, a GHSA query is answered as *unmatched* and a
warning is logged at startup.

> **Tip:** `python3 fetch-data.py` runs every `build-or-refresh-*.py` script in order
> (forwarding any arguments, e.g. `--offline`), so one command refreshes both the GHSA copy and
> the KEV catalog before the plugin is built.

### The shared `CVE2GHSA` mapping

The CVE↔GHSA association is read from the `cve2ghsa.tsv` index through `CVE2GHSA`, the one place the plugin's
two providers share it. The GHSA provider uses its **forward** direction (the advisories that alias a CVE);
the KEV provider uses its **reverse** direction (the CVEs a GHSA advisory aliases), which `CVE2GHSA` indexes
so the reverse lookup is a map access.

### KEV `sbomble.source` meta properties

As with the GHSA provider, every KEV answer begins with these:

| property | meaning |
| --- | --- |
| `sbomble.source` | always `LOCAL KEV DB` — the answer came from the bundled catalog copy, no network was used |
| `sbomble.source.url` | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` |
| `sbomble.source.version` | the catalog's `catalogVersion` |
| `sbomble.source.published` | the catalog's `dateReleased` |

The last three are read from `kev.properties`, which `build-or-refresh-kev.py` writes from the downloaded
catalog.
