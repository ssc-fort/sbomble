# sbomble component functionality plugin

This plugin classifies versioned Maven, npm and PyPI packages using the static analyser copied from
`functionality-mapping-classifier/`. It replaces the previous mvnrepository.com category database.
Java bytecode and Python/JavaScript source callsites are matched against bundled standard-library API
patterns. Package code is never installed, imported or executed.

## Build and install

Requires Java 17+ and Maven. The plugin is a module of the sbomble build, so `mvn package` at the root of
sbomble builds it too. To build only this plugin and the SPI it needs, from the root of sbomble:

```sh
mvn -pl plugins/functionalities -am verify
```

`verify` also runs `PluginPackagingIT`, which loads the packaged jar the way the server does. Copy
`plugins/functionalities/target/sbomble-functionalities-<version>.jar` into sbomble's `ext/` directory
(`scripts/install-plugins.sh` does this for every plugin) and restart sbomble. It replaces the jar this
plugin had when it was built in a repository of its own, `sbomble-component-classification-*.jar`:
`scripts/install-plugins.sh` removes that one too, unless it is run with `--keep`; otherwise remove it from
`ext/` by hand, or the server loads the plugin twice. The JAR bundles the analyser,
pattern tables, archive readers and Tree-sitter parsers/native libraries. The SPI and SLF4J remain
provided by sbomble; ASM, Commons and Jackson are relocated to avoid host dependency conflicts.

Python/JavaScript parsing uses JNI. On JDKs that require native access, start sbomble with
`java --enable-native-access=ALL-UNNAMED -jar server/target/sbomble.jar ...`. Java-only analysis does
not initialise the native source parsers. Supported native platforms follow the bundled Tree-sitter binding.

## Package resolution

The SPI still accepts a component purl. A version is now required: different releases and artifacts can
have different capabilities. CPEs, malformed purls, unversioned packages and unsupported ecosystems
produce `unknown` with an explanatory `note`.

- Maven: check the local Maven repository first, then download the exact artifact from Maven Central.
  `type=jar|war|zip|pom` and `classifier` qualifiers select the artifact. Maven snapshots require an
  explicit local mapping; floating/snapshot resolution is not performed.
- npm: read the exact version's registry metadata, download its tarball and verify the registry SHA-1.
  Version tags and ranges are not resolved.
- PyPI: read the release JSON API, prefer a source distribution, otherwise choose the first supported
  wheel by filename, and verify the release SHA-256. The selected file is recorded in provenance;
  platform-specific releases can differ, so use a local mapping when a particular distribution matters.

### Disk cache

The plugin's download cache holds **at most 1,000 packages**, keyed by canonical purl, including its
version, qualifiers and subpath. Registry URL changes do not change the key. Different versions or
artifact selectors have separate entries. A SHA-256 of the purl supplies a safe directory name; the
original purl is retained in the entry manifest.

Each entry lives at `packages/<purl-sha256>/` within the service working directory and contains the
package file, release metadata where needed, source URL, and a SHA-256 of the downloaded file. A cache
hit checks that checksum and updates the entry's persistent access time. The package and metadata
count as **one entry**. Classification results are not cached: each request analyses the cached package
using the current bundled patterns.

Eviction is **least recently used**: inserting the 1,001st package deletes the least recently accessed
entry, including its metadata. Entries survive server restarts and have no time-based expiry. A later
request downloads an evicted package again; in offline mode a cache miss fails explicitly. This is a
package-count limit, not a total-byte limit. Downloads are individually limited to 256 MiB/artifact and
8 MiB/metadata response.

Downloads are staged and checked before the entire entry is published atomically. Failed downloads
leave no entry; abandoned staging directories are cleaned on the next cache access. JVM and filesystem
locks serialize cache access through download and analysis, preventing duplicate concurrent fills and
eviction of an artifact being analysed, including when servers share a cache directory. The earlier
unbounded URL-keyed `artifacts/` cache is deleted on first use of the new cache and repopulated on demand.

Explicitly mapped local inputs and files already in the Maven repository are read in place; they are
outside this plugin-managed download cache and are never evicted. npm/PyPI registry digests are checked
before caching; Maven downloads currently have no independent registry checksum verification. All
cached artifacts receive a local SHA-256 for subsequent corruption checks. Network errors, missing
files, checksum failures and parse failures raise `ServiceUnavailableException` rather than claiming
the package has no functionality.

Only the public registries above are used. Repository URLs in purl qualifiers are not followed; qualifiers
other than the Maven selectors above require a local mapping. Purl subpaths do not restrict analysis:
the whole selected package is inspected. Nested dependency archives are not traversed.

Registry protocols: [Maven repository layout](https://maven.apache.org/repositories/layout.html),
[npm metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md), and
[PyPI release JSON](https://docs.pypi.org/api/json/).

## Settings

The service ID remains `io.sbomble.plugin.classification.ComponentClassificationProvider`. Set these
properties in sbomble's `application.properties`, using that full ID in the prefix:

```properties
sbomble.service.io.sbomble.plugin.classification.ComponentClassificationProvider.offline=false
sbomble.service.io.sbomble.plugin.classification.ComponentClassificationProvider.mavenRepository=/path/to/.m2/repository
sbomble.service.io.sbomble.plugin.classification.ComponentClassificationProvider.targetJavaVersion=17
sbomble.service.io.sbomble.plugin.classification.ComponentClassificationProvider.artifacts=/path/to/artifacts.json
```

All are optional. `offline` defaults to false; when true, local files and existing cache entries are
usable but a cache miss fails. `mavenRepository` defaults to `~/.m2/repository`. `targetJavaVersion`
defaults to the host Java version and selects JVM multi-release archive variants; JDK symbol resolution
still uses the host runtime.

`artifacts` names a JSON object mapping exact purls to local files or directories, taking precedence
over registry resolution. Relative paths are resolved against the manifest's directory:

```json
{
  "pkg:maven/com.example/library@1.2.3": "packages/library-1.2.3.jar",
  "pkg:npm/%40example/widget@2.0.0": "packages/widget-2.0.0.tgz",
  "pkg:pypi/example@1.0": "packages/example-1.0.whl"
}
```

Use this for private packages, offline inputs, snapshots, or specific platform distributions.

## Provider output

`classify(String)` returns the distinct taxonomy labels supported by the selected package.
`data(String)` adds the versioned purl, evidence records and analysis provenance:

```json
{
  "categories": ["filesystem-read"],
  "matched": "pkg:npm/example@1.0.0",
  "evidence": [
    {"category": "filesystem-read", "reason": "Markdown callsite explanation with API and source location"}
  ],
  "provenance": {
    "classifier": "functionality-mapping-classifier",
    "method": "static standard-library callsite analysis",
    "artifact": "https://registry.npmjs.org/example/-/example-1.0.0.tgz",
    "targetJavaVersion": 17,
    "hostJavaVersion": 17
  }
}
```

Evidence is ordered by category and reason. Several records may support the same category.
Each evidence record also carries a `callsite` object with `language`, `api`, `caller`, `entry`, `kind`
and `detail`. Available positions (`line`, `column`, `instruction`), JVM descriptors, the original source
callee and source-analysis limitations are included when applicable. Missing source positions are
omitted. The original `category` and Markdown `reason` fields are retained.
 An analysis
with no supported callsites returns `categories: ["unknown"]`, empty evidence and a note explaining
that other functionality remains unassessed. The old human-readable database categories and database
provenance fields are no longer returned. `matched` now includes the selected version and qualifiers.

Findings describe potential capabilities, including private methods, initialisers and shipped tests;
they do not establish runtime reachability or distinguish supplied functionality from internal use.
Third-party API calls do not inherit their dependencies' labels. Custom implementations and APIs absent
from the pattern tables can be missed. Supported inputs include JVM archives/classfiles, Python and
JavaScript source, wheels, tarballs, ZIPs and directories. TypeScript, Python bytecode, native extensions
and nested archives are not analysed.

## Unexpected functionality analysis

The same JAR also registers `UnexpectedFunctionalityAnalysis` through `io.sbomble.spi.Analysis`, with
ID `unexpected-functionalities` and name **Unexpected dependency functionalities**. Open sbomble's
analysis panel, choose that analysis, select the categories you consider unexpected, and run it.
The category selector contains every label from `FunctionalityCategory` and permits multiple selections.
No categories are selected by default; an empty selection asks the user to select categories and does
not download or classify anything. The accompanying sbomble form-renderer change supports enum arrays;
rebuild sbomble to get that multiple-selection control.

The analysis walks direct and transitive dependencies from the root, classifying each component ID
once, handling cycles and duplicate entries. The application root itself is excluded. Test/build-only
components and their branches are excluded unless **Include test and build dependencies** is checked.
Components disconnected from the root are outside the walk (sbomble normally attaches imported orphans
to the root).

A `WARN` finding is returned for each matching dependency/category, with matching callsite reasons,
the number of supporting evidence records, artifact provenance and a shortest dependency path. Matches
mean that the user-selected functionality has static evidence; they are review prompts, not a claim
that the code executes or is malicious. Packages that cannot be downloaded/classified or that have no
supported evidence receive separate `INFO` findings of kind `functionality-unassessed`, with the reason.
The summary reports classified, unassessed and flagged dependency counts.

`getAnalysisReport(Sbom, Map)` produces a custom server-generated Markdown report. Each flagged
dependency has a section, with a callsite table per selected functionality. Columns show the API,
caller, package entry, source position/bytecode instruction and original source callee where applicable.
JVM descriptors and method-reference kinds are retained. Shared explanations are written once below
the table; when several explanations apply, rows reference numbered explanations. A missing JVM source
line is stated explicitly, and source-analysis limitations are collected at the end. Unassessed packages
keep their own findings table.

Both `analyse` and `getAnalysisReport` use the same request-local run implementation. Report formatting
never re-fetches or re-classifies a dependency, and no document or report state is retained between runs.
The JSON findings still contain one finding per dependency/category, scalar values, the original joined
reason strings, evidence count and dependency path. Reason-only responses from an older provider are
rendered as a simple evidence table without reverse-parsing their prose. Reports use sbomble's existing
generic Markdown renderer; this report layout requires no SPI or client changes.

The analysis declares a dependency on the existing component classification provider and obtains it
through `resolved(Registry)`. It reuses that provider's settings and 1,000-package disk cache; no separate
cache or registry configuration is needed for the analysis. The server only offers it when the
classification provider is available.

The JSON API accepts the same options as the form:

```json
{"categories": ["network-client", "process-os"], "includeTests": false}
```

Use `GET /analysis/unexpected-functionalities/form` for the schema, and pass these options as the JSON
`form` query parameter to `/analysis/unexpected-functionalities/json` or `/analysis/unexpected-functionalities/md`.
Invalid category labels and malformed option types are rejected.

## Source and tests

The copied analyser remains under `org.sscfort.functmapping.classifier` with its original package-relative
resources under `src/main/resources/org/sscfort/functmapping/classifier/{jvm,npm,py}`. Keep these paths
when updating the copied code. The three TSV tables contain category, API owner, method, descriptor/call
kind and explanatory detail; patterns require actual callsite evidence. The copied classifier has a
local extension that retains `CallsiteEvidence` alongside each original reason; preserve this extension
when refreshing the copied code.

The classifier's regression suite and pinned package fixtures are included. The taxonomy test loads
`src/test/resources/package-functionality-taxonomy.md` from the test classpath. This bundled snapshot
comes from `functionality-mapping-dataset/package-functionality-taxonomy.md`; builds do not require a
taxonomy file in a parent directory or sibling repository. Provider/resolver tests cover version selection, all three ecosystems,
offline/cache behavior, the 1,000-package LRU limit, restart persistence, concurrent access, integrity
checks, evidence output and failure handling. Tests use local fixtures
and mocked registry responses; they do not contact registries or execute analysed packages.
