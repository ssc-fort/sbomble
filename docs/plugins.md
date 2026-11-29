# Writing plugins

The plugin interface: what a data provider and an analysis are, and how a plugin is built and installed. The plugins in this repository are described in [plugins/README.md](../plugins/README.md).

## Data providers

A node is served as what it is and what is known about it, and the two are kept apart. `id` and `type`
say which node this is; everything else is an answer. Every data provider that is loaded is asked about
the node, and `properties` holds what each of them said, keyed by the id of the provider:

```json
{
  "id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
  "type": "component",
  "location": { "firstLine": 19, "lastLine": 28 },
  "properties": {
    "sbom": {
      "bom-ref": "lib-a", "group": "org.apache.logging.log4j",
      "name": "log4j-core", "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "licenses": [ { "id": "Apache-2.0" } ],
      "vulnerabilities": [ "CVE-2021-44228" ],
      "dependencies": [ "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1" ],
      "duplicateCount": 1
    },
    "depsdev": { "latestVersion": "2.25.2" },
    "osv":     { "error": "the backend answered 503" }
  }
}
```

What the component is called, what it depends on and which licenses it is under are not fields of the
response: they are what the provider `sbom` answers, and it is one provider among them.
`io.sbomble.spi.sbom` has one implementation per kind of node, and all three report the id `sbom` and the
name `SBOM`.

**Everything that provider answers can be traced to an element of the document.** What sbomble worked out
for itself is not part of the answer, and is not served at all: not the ids it generates where a document
gives neither a purl nor a CPE (`pseudoId`), not the inverse of the dependency relationship
(`dependents`), and not a value renamed or filled in by a parser -- a license entry that carries only an
id has no `name`, and there is no `spdxId` repeating what the entry already called `id`. What a document
does not say, this provider does not answer.

A provider that does not know a node contributes nothing: an id can be a purl a backend has never seen,
and a provider saying so is not an error. A provider that fails contributes a block carrying an `error`
instead of properties, so that a client can show that the provider was asked and could not answer.
Providers reach a network, so they are all asked at the same time and are then given
`sbomble.provider-timeout` milliseconds; because they run at the same time, this bounds the response
however many of them are slow.

`GET /services` says which providers are loaded and what to call them:

```json
{ "sbom": { "name": "SBOM", "about": "…", "kinds": ["component", "license", "vulnerability"] } }
```

Providers are acquired through the java service loader, so a provider is added by putting a jar with an
implementation of `io.sbomble.spi.ComponentDataProvider`, `LicenseDataProvider` or
`VulnerabilityDataProvider`, and a `META-INF/services` entry for it, on the classpath. A provider is asked
whether it is `available()` once, when the server starts: one that says it is not -- no API key, no access
-- is not loaded and is not part of the server. One that passes and later fails is not dropped, what it
says then is reported in its block.

The `/tree` endpoint is deliberately not part of this: it is a view of the whole graph, and asking every
provider about every node of it is not what that endpoint is for. `?properties=true` there is what the
document records, flat, as before.

## Analyses

An analysis reads the SBOM that is loaded and reports what it found. It returns its findings as data --
`io.sbomble.spi.Result`, a summary and a list of `io.sbomble.spi.Finding` -- and the SPI renders the
report from them, so an analysis writes no tables of its own. A finding is:

- `nodes`, the ids of the things it is about, as the API addresses them: the id of the SBOM for a
  finding about the document, one for a finding about a node, two for one about a pair
- `kind`, a short stable string the analysis chooses, such as `gpl-license`. Findings of one kind are
  grouped and counted together, which a description does not allow
- `description`, what was found, in one sentence
- `values`, what was measured, such as `{"behind": 3, "unit": "major"}`. A value is a string, a boolean
  or a number, because it is a cell of a table
- `context`, a path of node ids in the domain model, from the root component through dependencies to
  the node the finding is about, e.g. `[root, a, b]`. Empty for a finding about the document
- `severity`, `INFO`, `WARN` or `ERROR`, or null for a measurement rather than a problem

`GET /analysis/{id}/json` is an analysis run as data -- the analysis, the document it ran over, the form it ran
with, and the result:

```json
{
  "analysis": { "id": "dummy-analysis", "version": "1.0.0" },
  "sbom": { "id": "urn:uuid:ad17cedd…", "source": "daleq.json", "hash": { "sha256": "8117d6e2…" } },
  "form": { "severityThreshold": 3 },
  "summary": "analysed daleq.json",
  "findings": [
    { "nodes": ["GHSA-pmhh-3w7g-xqp8", "pkg:maven/org.jsoup/jsoup@1.22.1?type=jar"],
      "kind": "vulnerability", "description": "scores 4.7",
      "values": { "score": 4.7, "threshold": 3.0 }, "context": [], "severity": "WARN" }
  ]
}
```

`GET /analysis/{id}/md` is the same run as markdown: the summary as a paragraph, then a table per kind
in the order the kinds first appear, headed by the kind as lowercase words (`not-spdx-listed` as "not
spdx listed"), each row a finding. The columns are severity, nodes and
description, then a column per key the findings of that kind measured (headed by the key as lowercase
words, e.g. `spdxListed` as "spdx listed"), then context, and a column that
no finding of that kind fills is left out -- no severity column on a table of measurements, no nodes
column when no finding names a node. A node id, a context and a severity are written in
backticks, so that a client can find them in the rendered report. An analysis that wants prose or a
mermaid figure around the tables overrides `getAnalysisReport` and calls `report(Result)` for the tables
themselves; `/json` is unaffected by that and always answers with the findings.

The format is a path segment rather than a content type the client negotiates, and the two differ in
nothing else: a request with no document loaded, a form that does not parse, and an analysis that fails
are refused the same way on both.

Analyses are acquired through the java service loader, like the data providers: a jar with an
implementation of `io.sbomble.spi.Analysis` and a `META-INF/services` entry for it, on the classpath.
`GET /analyses` says which are loaded and what to call them:

```json
[ { "id": "dummy-analysis", "version": "1.0.0", "name": "Example Analysis Plugin", "about": "…" } ]
```

`GET /analysis/{id}/form` answers with the options the analysis takes as a json schema, which is what a
client builds its form from. The keys and types it declares are the keys and types of the `form`
parameter the two report endpoints take.

## Building a plugin

There is an example plugin in `example-plugin/`. A plugin is built against `sbomble-spi`, the artifact
that holds `io.sbomble.spi` and the `io.sbomble.model` types its methods speak in. It is never built
against the server: `server/target/sbomble.jar` is an executable jar, every class in it sits under
`BOOT-INF/classes`, and a compiler cannot see those packages.

```
// install sbomble-spi, so that the plugin can resolve it
mvn install

// build plugin
cd example-plugin
mvn package

// then copy the built jar into the ext folder
cp target/*.jar ../ext

// from now on, run scripts/install-plugins.sh with --keep, or it removes this jar

// run sbomble with plugin(s)
cd ..
java -Dloader.path=ext -jar server/target/sbomble.jar example-sboms/daleq.json
```

An analysis is a plugin of the same kind: `io.sbomble.spi.Analysis` with its own `META-INF/services`
entry, built and deployed exactly as above. The example plugin carries one of each.

`mvn install` at the root installs the SPI, the server and the plugins; a plugin developed outside this repository resolves
`sbomble-spi` from GitHub Packages instead and needs no local build of sbomble at all. GitHub Packages
needs a token with `read:packages` in `~/.m2/settings.xml`, even for public packages. The scope of the
dependency is `provided`: the server brings the interface with it, and a plugin that bundled its own copy
would implement interfaces the server does not recognise.
