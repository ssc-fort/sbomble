## sbomble plugin for Reproducible Central data

### About

This is a [sbomble](https://github.com/jensdietrich/sbomble) plugin that says whether a Maven artifact has been
independently rebuilt from source by [Reproducible Central](https://github.com/jvm-repo-rebuild/reproducible-central),
and if so, whether the rebuild reproduced the artifact published on Maven Central.

It implements the `io.sbomble.spi.ComponentDataProvider` service (`JVMReproducibleCentralDataProvider`). The
component it is asked about is identified by its purl:

- a `pkg:maven/<groupId>/<artifactId>@<version>` purl is looked up; qualifiers (`?type=…&classifier=…`) and a
  subpath are ignored;
- anything else — another purl type, a purl without a version, an id that is not a purl — is answered with
  `attempted: false` and a `note` saying why, rather than refused.

Like the [vulnerabilities plugin](../vulnerabilities) this plugin uses **no network and no cache**:
every answer comes from an index of Reproducible Central that is bundled in the plugin's jar and read from the
classpath. The index is produced by `fetch-data.py` and must be built before the plugin is
built.

### Building and Installing the Plugin

The bundled index is large and regenerable, so it is **not committed**. Build it first, then build the plugin:

```sh
python3 fetch-data.py                                    # clone/refresh Reproducible Central and populate src/main/resources
cd ../.. && mvn -pl plugins/reproducible-central -am package   # build the plugin jar, with the index bundled
```

The plugin is a module of the sbomble build, so `mvn package` at the root of sbomble builds it too. Then drop
the resulting `plugins/reproducible-central/target/sbomble-reproducible-central-<version>.jar` into sbomble's
`ext/` folder, the same way as the other plugins.

If you build the plugin without running the script first, the plugin will refuse to start and log why — see
*The local index* below.

### Where the data comes from

For each release it has rebuilt, Reproducible Central keeps two records in
`content/<groupId as path>/<artifactId>/`:

- `<name>-<version>.buildinfo` — the rebuild's outputs: for every artifact (`groupId:artifactId`) the files it
  produced, each with its length and **sha512**;
- `<name>-<version>.buildcompare` — the result of comparing these files with the ones on Maven Central:
  `okFiles` (identical), `koFiles` (different), `ignoredFiles` and `missingFiles`.

One release usually covers several artifacts (e.g. `gson-parent-2.13.0.buildinfo` covers both `gson-parent` and
`gson`), and the artifacts of a release may be versioned independently of it. So the index is built per artifact,
from the files each artifact produced, and artifacts are matched to a comparison by file name.

The script decides the following for each artifact version:

- **attempted** — whether a `.buildcompare` covers the artifact's files. A release that only has a `.buildspec`, with no
  comparison recorded yet, is *not* attempted. Neither is a version Reproducible Central does not track, even when
  other versions of the artifact are tracked.
- **succeeded** — whether *this artifact* was reproduced. That means none of its files is in `koFiles` or
  `missingFiles`, and at least one is in `okFiles`; ignored files count neither way. Other modules of the same
  release don't matter. The "stabilized" comparison some records also carry is not used.
- **main file** — `<artifactId>-<version>.jar`, else the file without a classifier of another type (`.war`, `.nar`,
  `.zip`, …), else `<artifactId>-<version>.pom` (for a parent pom or a BOM). An artifact with only classified
  files (e.g. just a `-source-release.zip`) is not indexed.
- **sha512** — the hash the `.buildinfo` records for the main file. This is the hash of the **rebuilt** file: it
  equals the hash of the file published on Maven Central only if that file was reproduced. Reproducible Central
  records sha512 only, not sha1 or sha256.
- When the same artifact version is listed by more than one record, the record whose release version is the
  artifact's own is preferred, then the first by path.

### The local index

`fetch-data.py` uses only the Python standard library and needs `git` on the PATH. It:

1. clones Reproducible Central into `.reproducible-central`, or updates the clone if it is already there. It is a
   shallow, blobless clone with a sparse checkout of only the `*.buildinfo` and `*.buildcompare` files, about
   25k files;
2. writes the index to `src/main/resources/reproducible-central/<groupid>/<artifactid>.tsv`: one tab-separated file
   per artifact, with group and artifact ids lower-cased so the layout also works on case-insensitive file
   systems. Each file has one line per rebuilt version:

   ```
   key                              succeeded  file             sha512   buildcompare                                          buildinfo
   com.google.code.gson:gson:2.13.0 true       gson-2.13.0.jar  2321…    content/com/google/code/gson/gson-parent-2.13.0.buildcompare  content/com/google/code/gson/gson-parent-2.13.0.buildinfo
   ```

   The index is sharded so the plugin reads only the small file of the artifact it is asked about, instead of
   holding ~450k lines in memory. The `key` column is exact-case, so lookups stay case-sensitive, as Maven
   coordinates are;
3. writes `src/main/resources/reproducible-central.properties`, the build record read by the plugin (see below),
   with some counts.

`.reproducible-central`, `src/main/resources/reproducible-central` and
`src/main/resources/reproducible-central.properties` are all git-ignored.

Options:

```sh
python3 fetch-data.py --offline   # skip git, rebuild the index from the existing clone
```

The plugin checks on startup (`JVMReproducibleCentralDataProvider#init`) that the build record is on its classpath
and lists a non-zero number of rebuilt artifacts. If not, it throws a `ServiceUnavailableException` whose message
tells you to run `fetch-data.py` before building the plugin. So a plugin built without
the index is caught at startup, not at the first query.

### Data Model

Every answer is a flat map, translated to JSON by sbomble. It begins with the `sbomble.source` meta properties:

| key                        | value                                                                       |
|----------------------------|-----------------------------------------------------------------------------|
| `sbomble.source`           | always `LOCAL REPRODUCIBLE CENTRAL DB`                                      |
| `sbomble.source.url`       | `https://github.com/jvm-repo-rebuild/reproducible-central`                  |
| `sbomble.source.version`   | the commit of Reproducible Central the index was built from                 |
| `sbomble.source.published` | the timestamp of that commit                                                |

These are followed by the reproducibility data. There are three shapes.

#### 1. A rebuilt artifact

`data("pkg:maven/com.google.code.gson/gson@2.13.0")`:

```json
{
  "sbomble.source": "LOCAL REPRODUCIBLE CENTRAL DB",
  "sbomble.source.url": "https://github.com/jvm-repo-rebuild/reproducible-central",
  "sbomble.source.version": "be833449e5ba07d594ac973b231ed09014af86b5",
  "sbomble.source.published": "2026-11-02T08:36:58+00:00",
  "attempted": true,
  "succeeded": true,
  "file": "gson-2.13.0.jar",
  "sha512": "23212fd969a956a76214a65efde2d0c30846db8b3da185a9baa195504a6b1d0f17a4ad2c99e0915fb9673e4c28955372adf7f0e5f6e2e311efae6f22ba7c21d8",
  "record": "content/com/google/code/gson/gson-parent-2.13.0.buildcompare",
  "buildinfo": "content/com/google/code/gson/gson-parent-2.13.0.buildinfo"
}
```

| key         | value                                                                                              |
|-------------|----------------------------------------------------------------------------------------------------|
| `attempted` | `true`                                                                                             |
| `succeeded` | whether the rebuild reproduced the artifact (see *Where the data comes from*)                      |
| `file`      | the artifact's main file                                                                           |
| `sha512`    | the sha512 of the main file as rebuilt; it equals the published file's hash only if `succeeded` is `true` |
| `record`    | the path of the `.buildcompare` record in the Reproducible Central repository                      |
| `buildinfo` | the path of the `.buildinfo` record that `file` and `sha512` come from                             |

A record can be viewed at
`https://github.com/jvm-repo-rebuild/reproducible-central/blob/<sbomble.source.version>/<record>`.

#### 2. A Maven artifact version that has not been rebuilt

```json
{
  "sbomble.source": "LOCAL REPRODUCIBLE CENTRAL DB",
  "sbomble.source.url": "...",
  "sbomble.source.version": "...",
  "sbomble.source.published": "...",
  "attempted": false
}
```

#### 3. An id that cannot be looked up

This covers another purl type, a maven purl without a version, or an id that is not a purl:

```json
{
  "sbomble.source": "LOCAL REPRODUCIBLE CENTRAL DB",
  "sbomble.source.url": "...",
  "sbomble.source.version": "...",
  "sbomble.source.published": "...",
  "attempted": false,
  "note": "not a maven package url: Reproducible Central only covers artifacts published on Maven Central (purl type 'maven'), this purl is of type 'npm'"
}
```

### Tests

The tests use a small index under `src/test/resources` (fake `com.example` artifacts plus a test build record).
They do not use the network or the real index.
