## sbomble plugin for ecosyste.ms component metadata

### About

This plugin enriches the components of an SBOM with metadata from
[ecosyste.ms](https://ecosyste.ms), an open index of software packages across many registries. It is a
`io.sbomble.spi.ComponentDataProvider`: sbomble asks it about a component, and it answers with what
ecosyste.ms knows about that package.

The component id sbomble passes is a [purl](https://github.com/package-url/purl-spec) (for example
`pkg:npm/base62@2.0.2`) or a CPE. Each query is answered from a **local cache first, then the API**:

1. **Local cache** — the SQLite database of *critical* packages published by
   [ecosyste-ms/critical](https://github.com/ecosyste-ms/critical), bundled in this plugin's jar and read
   from the classpath. A purl found there is answered with no network call. See
   [Local cache](#local-cache-critical-packages).
2. **API** — for a purl the cache does not have (most packages are not "critical"), the plugin falls back
   to the [ecosyste.ms packages API](https://packages.ecosyste.ms):
   - a **purl** is looked up by its coordinates (`GET /packages/lookup?purl=…`);
   - an id that is a **repository URL** is looked up by that repository instead
     (`GET /packages/lookup?repository_url=…`);
   - anything else — a CPE, say, which ecosyste.ms does not index — is reported as *unmatched*.

Both paths extract the same kinds of property under the same names, and every answer says which source it
came from (see [the `sbomble.source` meta properties](#the-sbomblesource-meta-properties)). The API starts
on the **free, unauthenticated API tier**; an API key can be adopted later without any code change.

### Building and Installing the Plugin

- run `python3 fetch-data.py` to fetch the critical-packages cache into `src/main/resources` (optional — see
  [Local cache](#local-cache-critical-packages); without it the plugin builds fine and runs API-only);
- the plugin is a module of the sbomble build: `mvn package` at the root of _sbomble_ builds it with the
  rest, or `mvn -pl plugins/ecosystems -am package` builds only it and the _sbomble spi_ it needs;
- copy the built plugin `plugins/ecosystems/target/sbomble-ecosystems-<version>.jar` into sbomble's
  `ext/` folder to install it.

The jar is **self-contained**: the SQLite JDBC driver (Xerial) is shaded into it, and the SPI, Jackson and
slf4j are provided by the server. With the cache bundled the jar is large (~85–100 MB), since it carries
the ~84 MB database; without the cache it is small.

### Configuration

The plugin reads two optional settings, resolved by the server under the `sbomble.service.ecosystems.`
prefix (so they can be set in `application.properties`, as `-D…` system properties, or from the
environment as `SBOMBLE_SERVICE_ECOSYSTEMS_…`):

| setting   | property                                | default                                   | purpose |
|-----------|-----------------------------------------|-------------------------------------------|---------|
| `baseUrl` | `sbomble.service.ecosystems.baseUrl`    | `https://packages.ecosyste.ms/api/v1`     | the packages API to call; override to point at a self-hosted or mirrored instance |
| `apiKey`  | `sbomble.service.ecosystems.apiKey`     | *(none — free tier)*                       | when set, it is sent as an `Authorization: Bearer <key>` header |

With no `apiKey` set the plugin calls the free tier. To migrate to a key later, set the property; nothing
else changes.

### Polite pool

ecosyste.ms offers a [polite pool](https://ecosyste.ms/api): a more generous, separate rate-limit pool
for callers who identify themselves with an email address. This plugin joins it when the JVM system
property `ecosyste.ms.politepool.email` is set — pass it on the command line:

```
-Decosyste.ms.politepool.email=you@example.com
```

The plugin reads the property with `System.getProperty(...)` at startup (independently of the
`sbomble.service.ecosystems.*` settings above) and, when it is set, appends the address to every request
as a `mailto` query parameter, per the ecosyste.ms instructions
(`…/packages/lookup?purl=…&mailto=you@example.com`). When it is not set, requests go to the default pool
unchanged.

Logging:

- at **INFO**, on startup, when the polite pool **is** in use, naming the email it is using;
- at **WARN**, on startup, when it is **not** — the property is unset, so requests fall back to the
  shared public pool, which is rate limited more tightly than the polite pool; the warning explains the
  difference and points at <https://ecosyste.ms/api>;
- at **DEBUG**, the full request URL of every API call (including the `mailto` parameter).

The email is used only on the wire to ecosyste.ms; it is **not** written into the `sbomble.source.api`
property of an answer (that records the query URL without the `mailto` parameter).

### Local cache (critical-packages)

The plugin ships with a read-only SQLite cache of the *critical* packages tracked by
[ecosyste-ms/critical](https://github.com/ecosyste-ms/critical) (~9,700 packages across ecosystems). A
query whose purl is in the cache is answered from it, with no network call; everything else goes to the
API. The cache is read from the classpath with the [Xerial SQLite JDBC driver](https://github.com/xerial/sqlite-jdbc)
(`jdbc:sqlite::resource:critical-packages.db`), which is shaded into the plugin jar.

**Refreshing the cache.** The database is a release asset of ecosyste-ms/critical and is refreshed daily
upstream. `fetch-data.py` downloads the latest release's compressed database, decompresses it, and writes it
to `src/main/resources/critical-packages.db`:

```
python3 fetch-data.py        # set GITHUB_TOKEN to avoid GitHub's unauthenticated rate limit (optional)
```

Rebuild the plugin (`mvn -pl plugins/ecosystems -am package` at the root of sbomble) afterwards to bundle
the refreshed cache. The database (~84 MB) is
**git-ignored** — it is large and regenerable, so it is fetched rather than committed. The plugin works
without it: if `critical-packages.db` is not on the classpath, the cache is simply disabled and every
query goes to the API (logged at startup).

**What the cache has.** It stores the `packages` table joined with `repo_metadata` (the repository
metrics) and `advisories`. It does **not** store maintainers or the watcher count, so those are absent
from a local answer (the [maintainers rule](#the-maintainers-rule) still applies — e.g. Maven packages get
`maintainers: "n/a"`). Local answers are package-level: there is no version-detail lookup as on the API
path.

### In-memory API cache

Separately from the persistent SQLite cache, answers fetched from the **API** are held in an in-memory
[Guava](https://github.com/google/guava) cache, so a component asked about more than once in a run is
fetched once. Two constants control it (both `static final` in the provider):

| constant | value | meaning |
|----------|-------|---------|
| `CACHE_MAX_SIZE` | `1000` | the most answers held; the least-recently-used are evicted beyond this |
| `CACHE_TTL` | `24h` | how long an answer stays before it is fetched again |

It caches only **successful API answers** (matched, ambiguous, unmatched). It does **not** cache
local-cache hits (already fast) or `api-error` answers (so a transient failure is retried, not pinned for
24 hours). The cache is per server run and holds nothing across restarts.

### Data Model

Every answer **begins** with the [`sbomble.source` meta properties](#the-sbomblesource-meta-properties)
that say where it came from. The rest depends on the source:

- **From the API**, the plugin **passes the ecosyste.ms record through as it is**, under the field names
  ecosyste.ms uses (`snake_case`), with two adjustments: a small **blacklist** of keys is filtered out,
  and the `maintainers` field is annotated for ecosystems that do not have maintainers (see below). The
  whole response is read — nothing is truncated — and everything not blacklisted is kept, so new
  ecosyste.ms fields appear automatically without a code change.
- **From the local cache**, the plugin builds the answer from the `packages` row and its joined
  `repo_metadata` and `advisories`, under the **same key names** as the API for the same things. The cache
  is a subset, so some API fields (registry links, maintainers, the watcher count) are simply absent.

The sections below describe the API answers; the local answer is the same shape for the fields the cache
has.

#### 1. A matched package

The package record, exactly as ecosyste.ms returns it (API) or built from the cache row (local), minus the
blacklisted keys. This is a large object; the fields most often wanted for a component are:

| field | meaning |
|-------|---------|
| `name`, `ecosystem`, `namespace` | package identity within its registry |
| `description`, `homepage`, `keywords_array` | what it is |
| `repository_url` | source repository |
| `licenses`, `normalized_licenses` | declared and SPDX-normalised licences |
| `latest_release_number`, `latest_release_published_at`, `first_release_published_at`, `versions_count` | release history |
| `downloads`, `downloads_period` | download count and the period it covers |
| `dependent_packages_count`, `dependent_repos_count` | how widely it is depended on |
| `maintainers` | array of maintainer records — **but see the maintainers rule below** |
| `advisories` | security advisories ecosyste.ms attaches |
| `repo_metadata` | the source repository's record — **this is where the repository metrics live** |
| `purl` | the canonical purl |

**Repository metrics (stars, forks, issues, watchers)** live inside `repo_metadata`, and are additionally
**promoted to the top level** of the answer so a consumer that lists flat properties (such as the sbomble
UI) shows them directly:

| top-level key (promoted) | source | meaning |
|--------------------------|--------|---------|
| `stargazers_count` | `repo_metadata.stargazers_count` | stars |
| `forks_count` | `repo_metadata.forks_count` | forks |
| `open_issues_count` | `repo_metadata.open_issues_count` | open issues |
| `subscribers_count` | `repo_metadata.subscribers_count` | watchers |

The promotion copies, it does not move: each value is also still present under `repo_metadata`. The set
of promoted metrics is a static list (`PROMOTED_REPO_METRICS`). `repo_metadata` is populated only when the
package has a resolved source repository; a package with no linked repository has no `repo_metadata` and
so no promoted metrics.

**The maintainers rule.** Maintainer data is ecosystem-specific. Registries with maintainer/owner accounts
(npm, PyPI, RubyGems, NuGet, Packagist, …) return a populated `maintainers` array. Others identify a
package by coordinates or by its source repository and have no maintainer accounts, so `maintainers` comes
back **empty** — Maven Central is the confirmed example. For those ecosystems the plugin sets
`maintainers` to `"n/a"` and adds a sibling **`maintainers.note`** explaining why, so an empty list is not
mistaken for "not looked up":

```json
{
  "ecosystem": "maven",
  "maintainers": "n/a",
  "maintainers.note": "Maven Central identifies packages by group and artifact coordinates and by GPG signatures, not by named maintainer accounts, so ecosyste.ms records no maintainers for Maven packages. See https://ecosyste.ms/api.",
  "stargazers_count": 3641,
  "forks_count": 1755,
  "open_issues_count": 227,
  "subscribers_count": 111,
  "repo_metadata": { "stargazers_count": 3641, "forks_count": 1755, "open_issues_count": 227, "subscribers_count": 111, "…": "…" }
}
```

The ecosystems treated this way are a static, editable map (`MAINTAINERS_WITHOUT_ACCOUNTS`): `maven`
(confirmed), `go`, and `actions`. The rule only fires when `maintainers` is actually empty, so a registry
that turns out to report maintainers is never overwritten — a wrong entry is inert, not incorrect.

**The blacklist.** The keys filtered out of every record are a static set (`IGNORED_KEYS`), written as
dot-paths so a nested key can be named:

| blacklisted path | why |
|------------------|-----|
| `repo_metadata.tags` | the repository's full list of git tags — hundreds of entries for a popular project, and dominates the response size |
| `repo_metadata.scorecard` | the OpenSSF scorecard and all its checks — large, and a security concern of its own |

To drop another key, add its path to the set; to keep one of the above, remove it. Nothing else changes.

**Version detail.** When the queried purl carries a version (`pkg:npm/base62@2.0.1`) and the lookup
matched exactly one package, the plugin additionally fetches that version's record, passes it through the
same way (minus the blacklist), and adds it under `version` — e.g. `number`, `published_at`, `licenses`,
`status`, `integrity`, `download_url`, `purl`. This is best effort: if the version cannot be fetched, the
package is still answered, without it.

#### 2. An ambiguous lookup

Where the lookup matched **several** packages (for example a repository URL whose code is published to
more than one registry), the answer explains this and offers the matches as candidates, in the order
ecosyste.ms returned them:

```json
{
  "sbomble.source": "API",
  "sbomble.source.api": "…",
  "note": "the lookup matched 2 packages known to ecosyste.ms. They are offered as candidates, in the order ecosyste.ms returned them.",
  "candidates": [ { "name": "…", "ecosystem": "…", "…": "…" }, { "…": "…" } ]
}
```

Each candidate is a curated package as in section 1. (The cache keys on a unique purl, so a local answer
is never ambiguous.)

#### 3. An unmatched id

Where ecosyste.ms has nothing for the id — because it is a CPE, or simply unknown — the answer says so
rather than staying silent:

```json
{
  "sbomble.source": "API",
  "sbomble.source.api": "…",
  "status": "could not be matched to a package known to ecosyste.ms"
}
```

#### 4. A failed API query

Where the lookup **request itself fails** — ecosyste.ms answers with an error status, or cannot be
reached — the failure is reported as data under `api-error` rather than thrown, so the component still
carries something that says what went wrong:

```json
{
  "sbomble.source": "API",
  "sbomble.source.api": "https://packages.ecosyste.ms/api/v1/packages/lookup?purl=…",
  "sbomble.source.api.pool": "PUBLIC_POOL",
  "sbomble.source.cached": false,
  "api-error": { "statusCode": 503, "message": "<the error body ecosyste.ms returned>" }
}
```

| key          | meaning |
|--------------|---------|
| `statusCode` | the HTTP status the API answered with; **absent** when the API could not be reached at all |
| `message`    | the error text the API returned (trimmed), or why the request could not be made |

Notes:
- An `api-error` only arises on the API path (the cache does no network), so `sbomble.source` is `API`.
- A `404` is **not** an `api-error`: it is treated as "no such package" and reported as [unmatched](#3-an-unmatched-id).
- The **version** request (section 1) is an extra on top of the package. If it fails, the package is
  still answered — just without the `version` block — and no `api-error` is set.

#### The `sbomble.source` meta properties

Every answer **begins** with these, so a reader (and the UI) can see where the data came from:

| key | meaning |
|-----|---------|
| `sbomble.source` | `API` or `LOCAL CRITICAL DB` |
| `sbomble.source.api` | present when `sbomble.source` is `API`: the full API query URL that was called (omitted for an id that was never looked up; the polite-pool `mailto` is not included) |
| `sbomble.source.api.pool` | present when `sbomble.source` is `API`: which ecosyste.ms pool the request used — `API_KEY` if an API key is configured (not yet supported), else `POLITE_POOL` if the [polite-pool email](#polite-pool) is set, else `PUBLIC_POOL`. Not set on a local-cache answer, which makes no request. |
| `sbomble.source.cdb` | present when `sbomble.source` is `LOCAL CRITICAL DB`: the cache's build record (the `build_info` row), as sub-properties — `built_at`, `package_count`, `version_count`, `advisory_count` |
| `sbomble.source.cached` | boolean, on every answer: `true` only when the answer was served from the [in-memory API cache](#in-memory-api-cache); `false` for a fresh API answer, a local-cache hit, or an `api-error` |

```json
{
  "sbomble.source": "LOCAL CRITICAL DB",
  "sbomble.source.cdb": { "built_at": "2026-10-27T11:21:55.838Z", "package_count": 9730, "version_count": 1094280, "advisory_count": 5763 },
  "sbomble.source.cached": false,
  "name": "org.apache.logging.log4j:log4j-api",
  "ecosystem": "maven",
  "stargazers_count": 3640,
  "maintainers": "n/a",
  "maintainers.note": "…"
}
```

### Design notes

1. **Cache first, API second.** The bundled critical-packages database answers the common, high-value
   packages with no network call and no rate limit; everything else falls through to the API. A missing
   database degrades gracefully to API-only.
2. The **API** data model is **pass-through with a blacklist**, not a hand-picked subset. The whole
   response is read and everything is kept except the `IGNORED_KEYS` paths, so the answer stays close to
   ecosyste.ms's own schema and new fields appear without a code change. The **local** answer uses the same
   key names for the fields the cache has. The only field the plugin rewrites is `maintainers` (the
   `"n/a"` rule above).
3. The logic is tested **offline**: the API filtering/maintainers/promotion from recorded JSON in
   `src/test/resources/fixtures`, and the cache mapping from a tiny in-memory SQLite database built in the
   test (`EcosystemsLocalCacheTest`). Neither test uses the network or the bundled database.

### Common issues

The plugin is built against the SPI of the same _sbomble_ build, as a `provided` dependency, so its
version is always the server's. A jar from another build of _sbomble_, dropped into a server, is the usual
cause of a plugin that fails to load.
