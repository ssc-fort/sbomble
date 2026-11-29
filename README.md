# sbomble

A web based tool to view and analyse SBOMs: a server that imports CycloneDX and SPDX documents into a
domain model, and a web client that renders the model as a mermaid dependency graph.

## Build and run

```
mvn package
java -jar server/target/sbomble.jar [sbom-file]
```

Then open the client:

**http://localhost:8080/**

`mvn package` builds `server/target/sbomble.jar`, an executable jar that contains all dependencies and the
client. The server runs on `localhost:8080` by default, the port and the application name are configured
in `server/src/main/resources/application.properties`.

### Modules

```
.         io.github.jensdietrich:sbomble-parent -- the aggregator, packaging pom. Builds nothing of its
          own; `mvn package` and `mvn install` here build the modules below.
spi/      io.github.jensdietrich:sbomble-spi -- io.sbomble.spi and the io.sbomble.model types its
          methods speak in. A plain library, slf4j its only dependency, knows nothing of the server.
          This is what a plugin is built against.
server/   io.github.jensdietrich:sbomble-server -- the server. Depends on sbomble-spi, and holds
          io.sbomble.spi.sbom, the providers that answer from the document, which are implementations
          of the interface rather than part of it.
plugins/  io.github.jensdietrich:sbomble-plugins -- the plugins, one module and one jar each, built
          against the sbomble-spi of the same build. Not released with the two above.
```

The SPI and the server are released together from the root aggregator. The split is what makes the interface usable as a
compile dependency: an executable jar keeps its classes under `BOOT-INF/classes`, where a compiler cannot
find them, so the server could never be the artifact a plugin is written against.

#### Artifact names and file names

The server is published as **`sbomble-server`**, not `sbomble`. The coordinates name a component and
there are several of them, so `sbomble-server-0.0.7.jar` in a repository says which one it is where a
bare `sbomble-0.0.7.jar` would not -- and until 0.0.6 the artifact under that name was the executable jar,
which is not usable as a dependency at all.

The *file* the build produces keeps the short name: `mvn package` writes `server/target/sbomble.jar`, and
that is what `java -jar` is pointed at. So:

| | |
|---|---|
| `server/target/sbomble.jar` | the executable jar, what you run |
| `sbomble-server-<version>.jar` | the same jar installed in `~/.m2` or published to GitHub Packages |
| `sbomble-spi-<version>.jar` | the interface, what a plugin compiles against |

A module's output goes to `<module>/target/`, so the path is `server/target/`, not `target/server/`.
There is no jar at the top of the tree any more; a stale `target/` there is left over from before the
split and can be deleted.


### The two states

The server is either **empty** (no SBOM) or **loaded** (exactly one SBOM). It starts empty unless an SBOM
was given on the command line. `POST /sbom` moves it to loaded and replaces the document if one was already
there, `DELETE /sbom` moves it back to empty, and an import that fails leaves the current state untouched.
`GET /sbom` tells a client which state the server is in: 200 with the document metadata, or 404.

While the server is empty, endpoints that need an SBOM (`/tree`, `/sbom`, the node lookups) answer 404;
`/tree` and `/sbom` add `"state": "empty"` so a client can distinguish "nothing loaded" from "no such
node". The listing endpoints are well defined in both states and simply return nothing.

### Loading an SBOM

It can be loaded in three ways:

- as an argument: `java -jar sbomble.jar my-sbom.json`,
- in `application.properties`: `sbomble.sbom=/path/to/my-sbom.json`,
- at runtime: `curl -X POST -F file=@my-sbom.json http://localhost:8080/sbom`, which replaces the document
  that is currently loaded. A document that cannot be parsed is rejected without touching the one that is
  loaded.

## API

| endpoint | description |
|---|---|
| `GET /tree` | the SBOM as a tree, the top level object is the root node -- the program the SBOM is for. Parameters: `expand=first\|full`, `properties=true`. |
| `GET /mermaid` | the SBOM rendered as a mermaid flowchart (`text/plain`), the representation the client displays. Parameter: `tests=false` leaves the test dependencies out |
| `GET /metadata` | what the SBOM says about itself, as a flat table (see *Metadata* below) |
| `GET /hash` | the checksums of the document that is loaded, as algorithm to value: `{"sha256": "6f9669ba…"}` |
| `GET /raw` | the SBOM document itself, byte for byte as it arrived, served as `application/json` or `application/xml` |
| `GET /source` | the same document as a page that can be read (`text/html`): every line numbered, with the lines a node was defined on marked. Parameter: `lines`, e.g. `12-30` or `12-30,45` |
| `GET /metadatasummary` | a one line, plain text summary of the same (`text/plain`). Parameter: `locale`, a language tag such as `en-NZ` or `de-DE`, so that the creation time is written the way the reader expects |
| `GET /components/{purlOrCPE}` | what is known about a component: `id`, `type`, `location` and the answers of the data providers, see *Data providers* and *Where a node was defined* below. 404 if there is no component with this id |
| `GET /vulnerabilities/{cveOrAdvisory}` | the same for a vulnerability, 404 if there is no vulnerability with this id |
| `GET /licenses/{licenseName}` | the same for a license, 404 if there is no license with this short name |
| `GET /services` | the data providers that are loaded, keyed by the id their properties are returned under |
| `GET /analyses` | the analyses that are loaded, each with its id, version, name and about |
| `GET /analysis/{id}/form` | the options the analysis takes, as a json schema |
| `GET /analysis/{id}/md` | the report of an analysis run as markdown (`text/markdown`). Parameter: `form`, the options as URL-encoded json |
| `GET /analysis/{id}/json` | the same run as data: the analysis, the document, the form, the summary and the findings. Same `form` parameter |
| `GET /components`, `GET /vulnerabilities`, `GET /licenses` | listings, parameters: `q` (substring filter), `offset`, `limit` |
| `GET /componentlink/{purlOrCPE}` | the page the component is described on (`text/plain`), 404 if there is none (see *Links* below) |
| `GET /vulnerabilitylink/{cveOrAdvisory}` | the record of the vulnerability (`text/plain`), 404 if there is none |
| `GET /licenselink/{licenseName}` | the page the license is defined on (`text/plain`), 404 if the license is not a known one |
| `GET /sbom` | the metadata of the SBOM that is loaded |
| `POST /sbom` | imports an SBOM, replacing the one that is loaded, either as a multipart upload (`file`) or as the request body |
| `DELETE /sbom` | removes the SBOM that is loaded |

Ids contain characters that also structure a URL, in particular the `/` in purls. They can be sent as-is
(`/components/pkg:maven/org.apache.commons/commons-lang3@3.12.0`) or percent-encoded; the qualifiers of a
purl can be sent as the query string, or the whole id can be passed as `?id=`.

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

## Client

The client is a single page served by the server at `/`. It is deliberately thin: the conversion of the
domain model into a mermaid figure happens on the server (`io.sbomble.MermaidGenerator`, tested by
`MermaidGeneratorTest`), the client fetches the result from `/mermaid` and renders it.

- **The figure.** A mermaid flowchart in a pan/zoom viewport: drag to pan, cmd/ctrl+scroll to zoom, and
  buttons for zoom in / out / fit / 100% on the bar of the figure itself -- that bar is the only place
  they are, the toolbar at the top does not repeat them. The figure is fitted to the width of the
  viewport when it is rendered. Mermaid's edge and text-size limits are lifted so large SBOMs render.
- **Search.** The search box highlights every node whose label contains the query with an orange
  background and reports the number of matches; Enter steps through them, Escape clears. It offers
  autocomplete from the labels in the current figure (component names and vulnerability ids, each once).
- **The menu.** A right click on any node opens a menu. *show details* fetches the node from the API it
  belongs to -- `/components/{purlOrCPE}`, `/vulnerabilities/{cveOrAdvisory}` or
  `/licenses/{licenseName}` -- and shows the answer in the popup. *open website* opens the page the node
  is described on in a new tab, and is only offered for a node that has one. A right click on a
  `<<copy N/M>>` node shows the details and the website of the component itself: every node of the figure
  carries the id the API addresses it by, and a copy carries the id of what it is a copy of.

  *show source* opens the SBOM document itself in a new tab -- `/source` with the lines the node was
  defined on -- and is only offered for a node the document locates. A component points at *every* entry
  the document has for it, so a component the document lists twice marks both of them and the defect is
  there to see; a license points at the place the component it hangs off declares it, and a vulnerability
  at its entry. The figure carries the lines as `data-loc`, so the menu does not have to ask for them, and
  a copy carries the lines of the component it is a copy of.

  *go to first copy* is offered on a `<<copy N/M>>` node with N greater than 1 -- a copy that is drawn as
  a leaf and says `dependencies omitted`. It brings the first copy of that component into the middle of
  the viewport and selects it, which is where its dependencies, its licenses and its vulnerabilities are.
  The copies of a component are found by the id the node carries rather than by its label, so two
  components that are written the same way are not confused for one another.
- **Selection.** Clicking a node outlines its neighbourhood in orange -- the node, its parent, its
  direct dependencies and its vulnerabilities, plus the edges connecting them. A vulnerability and a
  license are selected the same way, which outlines the node and the component it hangs off. Clicking a
  `<<copy N/M>>` node shows the neighbourhood of the first copy, the one that carries the expanded
  subtree. Clicking empty canvas, or pressing Enter in the search box, returns to search highlighting.
- **The summary.** Under the header, the client shows the one line summary from `/metadatasummary` --
  the format with a link to its specification, the creation time written for the reader's locale
  (`navigator.language`), and the tools that produced the document. The format and the tools are links,
  to the specification and to the home pages. The checksums from `/hash` follow, in a monospace font, so
  that the document being viewed can be quoted exactly. A `[details]` link at the end of it
  opens a popup with a two column table of everything the document says about itself, fetched from
  `/metadata`. Escape, the close button or a click on the backdrop closes the popup.

  The popup is generic: `showDataDialog(url, title)` fetches a JSON object from an endpoint and shows it
  as a key / value table under the given title, so the same popup serves any endpoint that answers with a
  map. `[details]` is `showDataDialog('metadata', 'SBOM metadata')`, and *show details* on a node calls it
  with that node's endpoint. A 404 means there is nothing to show and is not an error; nested values are
  flattened into dotted keys the way `/metadata` already is, so the details of a component read as a table.
  A value under a key whose last segment is `url` -- `url`, `externalReferences.1.url` -- is shown as a
  link that opens in a new tab, if the value really is a http(s) url: the key says the document meant a
  url there, and the value says it kept the promise, so `mailto:` addresses and `NOASSERTION` stay text.
  *open in new tab*
  closes the popup and shows the same title and table as a page of its own, which is what you want when
  the table is long or you want to keep it next to the figure.
- **Test dependencies.** *show test components* in the toolbar draws them or leaves them out. It is only
  offered for an SBOM that has any -- `/sbom` reports how many -- and it is checked to begin with, so
  nothing is hidden unless it is asked for. Unchecking it asks the server for `mermaid?tests=false` and
  redraws: the figure is built there, so what comes back is a figure of what the program ships, with the
  copy numbers, the edges and the size of that smaller graph rather than a pruned version of the big one.
- **Analyses.** *Analyse* in the toolbar opens a panel under the figure, and the window is then split:
  the figure keeps the top of it and the panel the bottom, each scrolling on its own, so that a finding
  and the node it names are in view at once. The divider between them drags. The panel offers the
  analyses from `/analyses`, builds its form from the json schema of the one that is picked, and renders
  the markdown `/md` answers with, including a mermaid fence as a figure of its own. Every node id in
  the report that the figure draws becomes a link that selects that node and brings it into the middle
  of the viewport; an id the figure does not hold -- a test dependency that was left out -- stays text.
  The panel is about the document that was loaded, so loading or reloading one closes it.
- **Upload.** *Upload SBOM* (or dropping a file anywhere on the page) posts the document to `/sbom`,
  which replaces the SBOM the server holds, and the figure is redrawn. *Reload* re-fetches the figure,
  which is useful when the SBOM was replaced by someone else.
- **Links.** No node in the figure is a link. A click means the same thing everywhere -- it selects the
  node -- and the page a node is described on is *open website* in the menu, for every kind of node
  alike. The figure carries no mermaid `click` directive at all, which is also what keeps mermaid from
  turning a node into a link with a tooltip that covers the menu.

  The client does not ask for the links: the figure already carries the url of every node that has one,
  found by the same `io.sbomble.LinkResolver` the `*link` endpoints use.

There is deliberately no details table -- component, vulnerability and license details are available from
the API and will be presented differently.

`server/src/main/resources/static/mermaid.min.js` is mermaid 11.17.2, the unmodified `dist/mermaid.min.js` from
the [mermaid npm package](https://www.npmjs.com/package/mermaid) (MIT). It is vendored so that the client
works without internet access.

## Metadata

`io.sbomble.model.Metadata` is what a document says about itself: the format, the version of the format,
and the document level information -- the `metadata` object and the tools of a CycloneDX document, the
`creationInfo` of an SPDX document, and whatever else the document records there.

The formats differ here and keep changing between versions, so this part of the model is deliberately
generic: the entries are the JSON of the document as plain maps, lists and values, in document order. Only
the format and its version are modelled explicitly. The parts of a document that *are* represented in the
domain model are not repeated -- components, dependencies, vulnerabilities, licenses, and the
`metadata.component` of a CycloneDX document, which is the root of the SBOM.

`GET /metadata` (and `Metadata.flatten()`) turns this into a flat table for display: nested objects
contribute dotted keys and the elements of an array are numbered from 1.

```
format                                = CycloneDX
formatVersion                         = 1.6
serialNumber                          = urn:uuid:ad17cedd-2c4d-4260-a71c-e19360162d2e
metadata.timestamp                    = 2026-08-24T20:27:58Z
metadata.lifecycles.1.phase           = build
metadata.tools.components.1.bom-ref   = pkg:npm/@cyclonedx/cdxgen@12.8.4
metadata.tools.components.2.name      = grype
creationInfo.created                  = 2026-01-15T09:00:00Z          (SPDX)
creationInfo.creators.1               = Tool: sbomble-testdata-1.0    (SPDX)
```

Empty objects and empty arrays carry no value and are not reported.

### The summary

`Sbom.getMetadataSummary(Locale)`, served by `GET /metadatasummary`, condenses the same information into
one line of plain text: the format and its version linked to the specification where that version is
known, the time the document records as its creation time, and the tools that produced it, each linked to
its home page where sbomble knows the tool.

```
[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), created Aug 24, 2026, 8:27:58 PM UTC,
    tools: [cdxgen 12.8.4](https://github.com/CycloneDX/cdxgen),
           [grype 0.109.0](https://github.com/anchore/grype),
           [parlay](https://github.com/snyk/parlay)
[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), created 24.08.2026, 20:27:58 UTC, ... (de-DE)
[SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/), created 15.01.2026, 09:00:00 UTC, tools: sbomble-testdata 1.0
```

(one line in reality, wrapped here to fit)

A client shows this as

```
CycloneDX 1.6, created Aug 24, 2026, 8:27:58 PM UTC, tools: cdxgen 12.8.4, grype 0.109.0, parlay
```

with the format and each tool linked.

The creation time is written to the second the way the locale passed as `locale` writes a date and a time
(the first two lines above are the same document for `en-US` and `de-DE`), `en-US` if the parameter is
missing or is not a language tag. The time keeps the time zone the document recorded it in, which is named
after it. A time the document records in a form that cannot be parsed is reported unchanged rather than
dropped, and a document that records no creation time or no tools says so.

The tools come from `metadata.tools.components` and `metadata.tools.services` (CycloneDX 1.5 and later),
from the `metadata.tools` array (CycloneDX 1.4 and earlier), and from the `creationInfo.creators` entries
that name a tool (SPDX) -- creators that are people or organisations are not tools. A tool that is one of
the tools sbomble knows is linked to its home page: `cdxgen`, `syft`, `grype`, `trivy`, `bomber` and
`parlay` (`Metadata.TOOL_HOME_PAGES`, one line per tool to extend). Anything else is named without a link.
A version the document does not record, or records as `unknown`, is not written -- the tool is named on
its own.

Links -- the specification of the format and the home pages of the tools -- are written in the markdown
form `[text](url)`, so a reader of the plain text sees where a link goes while a client shows the text as
the link and no url at all.

The links to the specifications are a fixed table too: CycloneDX 1.0 to 1.7 and SPDX 2.2, 2.3 and 3.0. A
version that is not in it gets no link, which is what a format released after this build looks like.

## The document itself

`GET /raw` hands back the document that is loaded, byte for byte as it arrived -- the file that was given
on the command line, or what was uploaded. Everything else the server answers is what it *made* of the
document, and a model cannot be turned back into the file it was built from: a parser normalises, leaves
out what it does not represent, and says nothing about how the file was laid out. So this is what to read
when the question is what the document actually says, and it is the file the checksums below identify.

`SbomService` keeps those bytes beside the model and lets go of them together with it, so the two can
never disagree; the cost is the size of one document, and the server views one at a time. The response
carries no charset of the server's own -- an XML document declares its encoding itself, and nothing is
re-encoded on the way out -- and offers the name the document arrived under as the file name, so that
saving the response keeps it. The client has it as `[show raw]` on the summary bar, beside `[details]`; `GET /source` serves the same
bytes as a page that can be read, see *The source view* below.

## Where a node was defined

Every node of the domain model records **where in the SBOM source document it was defined**: the first and
the last line of the entry it was imported from (`io.sbomble.model.Location`, `Node::getLocations`). A
component is located by its entry in `components` (or by `metadata.component` for the root), a
vulnerability by its entry, a license by the `licenses` entry -- or the `licenseDeclared` /
`licenseConcluded` field -- that declares it.

This is provenance, not identity. It is what tells apart the nodes a document gives the same id, and those
are more common than they look:

- a **component the document lists twice** becomes a `Component` and a `DuplicatedComponent` that share an
  id (see *Deduplication*), and each records the lines of *its own* entry,
- a **license or a vulnerability** is one node however many components declare it, so it collects one
  location per declaration, in document order.

Two entries cannot occupy the same lines, so the locations always differ. Nodes that occur several times in
the *figure* are a different matter and are not distinguished here: a `<<copy N/M>>` is one more place a
component is used and not one more place it is declared, so every copy points at the same entries.

A node no location could be worked out for has none, is served without one, and carries no `data-loc` in
the figure -- a component that only exists because something referred to an id the document does not
declare, and a root sbomble generated for a document that has none.

### In the API

`location` is the first place the document defines a node, and `locations` every place, present when there
is more than one. Both sit beside `id` and `type` and are not properties: a line number is not something
the document *says*, it is where the document says it, so it is not an answer of a data provider.

```json
{
  "id": "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
  "type": "component",
  "location":  { "firstLine": 19, "lastLine": 28 },
  "locations": [ { "firstLine": 19, "lastLine": 28 }, { "firstLine": 38, "lastLine": 47 } ],
  "properties": { }
}
```

A component is located by **every entry the document has for its id**, its duplicates included -- asking a
duplicate answers the same, the way a duplicate answers for the component it duplicates everywhere else.

### Reading the lines off a document

A parse tree says what a document contains and nothing about how it was laid out: jackson builds a
`JsonNode` without a position, and a DOM element has no line number either. `io.sbomble.sbom.Locations` is
the index that keeps that information beside the tree while a document is imported. It is keyed by
*identity* -- two entries written identically are equal as parse trees and are still two entries in two
places, which is the whole point -- and it is dropped once the import is done; what survives is the
locations the nodes carry.

- **JSON** (CycloneDX and SPDX) is read with the streaming parser rather than `ObjectMapper.readTree`, so
  that the position of every token is kept: the first line of a value is the line its first token is on,
  the last line of an object or an array the line of its closing bracket. The nodes of the tree are built
  there rather than by the mapper, because jackson shares the instances it uses for some values and a
  shared instance cannot say where it came from.
- **CycloneDX XML** is converted into the JSON representation before it is imported
  (`CycloneDXXmlConverter`), which would lose the layout of the file the reader actually has. It is
  therefore read with StAX rather than by a document builder: the reader reports a position for every
  event, the first and the last line of each element are kept on it as user data, and the conversion
  records them for what each element converts to. So a node imported from an XML document reports lines of
  *that* document, and `source` shows the XML.

The line numbers are the line numbers of the file as it arrived. Nothing is reformatted anywhere -- `raw`
and `source` serve the same bytes -- because a line number means nothing about any other layout of a
document.

## The source view

`GET /source` is the document that `/raw` serves, as a page that can be read: every line of the file,
numbered, with the lines given as `lines` marked and the first of them scrolled into view. `lines` takes
the form the locations of a node are written in -- `12-30`, `12`, or a comma separated list of either --
and a part of it that does not name lines is ignored, so a parameter that says nothing yields the document
with nothing marked rather than an error.

The page is self contained: the style and the script are inline, the document is in it, and nothing is
fetched from anywhere, so it works without a network and can be saved as it is. The line numbers are
links: clicking one marks that line and makes the url address it, and *copy link* copies that url, so a
line of a document can be pointed at from somewhere else.

The client offers it as *show source* in the menu a right click on a node opens.

## The checksum of a document

`SBOMParser` computes the SHA-256 of every document it imports, over the bytes as they were read -- the
file named on the command line, or what was uploaded -- before anything is parsed or converted. The value
is a property of `io.sbomble.model.Sbom` (`Sbom.SHA256`, lower case hex), `Sbom::getHashes` is the
algorithm-to-value view of it, and `GET /hash` answers with that view.

It identifies the file, not the program: two documents that describe the same program differ here if a
single byte of either differs, which is what makes it worth quoting next to a result. The client shows it
at the end of the summary line. `SBOMParserTest` checks the value against an independently computed digest
for every document in the test corpus, and `APITest` checks the endpoint, including that the value follows
the document when another one is uploaded.

## Test dependencies

`io.sbomble.model.Component.isTest()` says whether a component is only used to build or to test the
program rather than being part of what ships. It is false until one of three rules sets it, and
`io.sbomble.model.Scopes` documents and implements them:

1. **What the document records.** The `TEST_DEPENDENCY_OF`, `TEST_OF`, `TEST_CASE_OF` and `TEST_TOOL_OF`
   relationships of SPDX, and the scope a CycloneDX document records as a property of a component -- the
   CycloneDX maven plugin writes `cdx:maven:package:scope = test`. Applied while the document is parsed.
2. **What the component is.** Most documents record no scope at all: a container scanner has no idea what
   a maven scope is, and neither cdxgen nor trivy writes one, which is why the junit stack of
   `example-sboms/daleq.json` and `example-sboms/yamf.json` used to be drawn as runtime dependencies. A
   component whose id -- its purl or its CPE -- matches one of the regular expressions in
   `spi/src/main/resources/masterdata/test-frameworks.regex` is a test dependency. That file is master data:
   one pattern per line, a comment above each saying what it is for, matched case insensitively, and a
   line that does not compile is logged and skipped rather than failing the import. Entries can be added
   and removed there without touching any code.
3. **Where it can be reached from.** A component that the root reaches only by passing through a test
   dependency is one as well: nothing that ships uses it. This is decided by walking out from the root
   twice, once stopping at every test dependency and once not stopping at all -- a component the second
   walk reaches and the first one does not has no way to the root that avoids the tests. A component that
   neither walk reaches is left alone: it is not connected to the root, and nothing follows from paths
   that do not exist.

A duplicate has no flag of its own; it answers for the component it duplicates, and setting it there sets
it on that component.

The figure can be drawn without them: `GET /mermaid?tests=false` leaves out the flagged components and
everything the figure only reached through them -- their copies, their licenses and their vulnerabilities
-- and renders what is left, so the copy numbers and the size of the figure are those of the smaller
graph. A component that the program uses as well stays, however many test dependencies also reach it.
`GET /sbom` reports `testComponentCount` so that a client knows whether there is anything to leave out;
the client offers it as *show test components* in the toolbar.

The lookup list names frameworks and nothing else. Their internals are absent on purpose -- opentest4j,
apiguardian, byte-buddy, objenesis -- because rule 3 reaches those when nothing outside the tests uses
them and leaves them alone when something does. Naming conventions are absent too: an artifact whose name
ends in `test` is not evidence of anything, and a component the document says nothing about is drawn as
what it is, an ordinary dependency.

`ScopesTest` covers each rule on its own and pins the result for the two real documents: 8 test
dependencies in daleq and 7 in yamf -- the JUnit 5 stack in both, plus opentest4j and apiguardian, which
only it reaches -- and none at all in the documents that have none.

## Links

`io.sbomble.LinkResolver` finds the page a component, a vulnerability or a license is described on. It is
used by the three `*link` endpoints and by the figure, so both answer the same url for the same node.

There are two sources, and they are used in this order.

**What the document says.** The formats have fields for this, and they are read first: the
`externalReferences` of a CycloneDX component (`website`, then `vcs`, then `distribution`), the `homepage`
and the `downloadLocation` of an SPDX package, the `url` of a license, and the `source` and the
`advisories` of a vulnerability. Only http(s) urls are used, which also keeps out the placeholders SPDX
writes (`NOASSERTION`, `NONE`).

A url the document gives for a *vulnerability* is only used if it mentions that vulnerability. Documents
in the wild name a query over a whole ecosystem as the source -- yamf's enriched SBOM has
`"source": {"name": "ghsa", "url": "https://github.com/advisories?query=...ecosystem%3Amaven"}` on every
one of its ten CVEs -- and a query over an ecosystem is not the record of anything.

**What the id says**, where a url can be constructed from it with confidence:

- a **purl** names the repository a package is published in and the name it is published under:
  `pkg:maven/g/a@v` becomes `https://central.sonatype.com/artifact/g/a/v`, `pkg:npm/lodash@4.17.21`
  becomes `https://www.npmjs.com/package/lodash/v/4.17.21` (a scoped package keeps its scope:
  `@babel/core`), and `pkg:pypi/flask@2.3.3` becomes `https://pypi.org/project/flask/2.3.3/`. Purls are
  parsed by [packageurl-java](https://github.com/package-url/packageurl-java), the reference
  implementation. Other repositories return 404 rather than a guess, and so does a CPE: a CPE identifies a
  product in the NVD dictionary, not a package in a repository, so there is nothing to construct from it.
- a **CVE** addresses a record of the National Vulnerability Database
  (`https://nvd.nist.gov/vuln/detail/CVE-2021-44228`), a **GHSA id** a record of the GitHub advisory
  database. Ids of other schemes have no pattern and return 404.
- a **license short name** is looked up in `server/src/main/resources/masterdata/licenses.properties`, which associates the
  short names sbomble uses as license ids (see `LicenseDictionary`) with the page the license is defined
  on -- `Apache-2.0 = https://www.apache.org/licenses/LICENSE-2.0`. The page of the body that stewards the
  license is used where there is one (apache.org, gnu.org, mozilla.org, eclipse.org, ...), the page of the
  Open Source Initiative otherwise. Entries can be added there without touching any code. A license that
  is not in the table gets no link: a license that cannot be identified must not be presented as one that
  is.

Everything else has no link, and the endpoints answer 404 -- a guessed link that lands on the wrong
project or the wrong license is worse than no link at all. The `*link` endpoints answer from the id alone,
so they also work while the server holds no SBOM.

## The mermaid figure

The conventions follow the cdx-spike prototype:

- The figure is a tree with the application at the root. The dependency graph is a DAG, so a component
  that is used in several places is unfolded into one node per usage context, labelled
  `<<copy N/M>>`. Only the first copy shows the component's own dependencies, every other copy is a leaf
  and says `dependencies omitted`, so each shared subtree occurs exactly once. Cycles are broken the same
  way.
- Runtime and compile-time dependencies have a light blue background, test dependencies a light grey one.
  A component is drawn as a test dependency if, and only if, the model flagged it as one -- the figure
  decides nothing here, see *Test dependencies* below. Every copy of a flagged component is grey as well.
- A component with an active vulnerability gets a thick red border and a bold red font. A vulnerability
  assessed as not affecting the application (a VEX analysis state of `not_affected` or `false_positive`)
  is purple instead.
- The licenses of a component are round nodes too, light orange with a dark blue border, labelled with the
  short name of the license (`MIT`, `Apache-2.0`). A license is drawn per component, under the copy that is
  expanded, so the figure shows what each component is licensed under rather than one shared license node.
- Every label carries the icon of its kind: a puzzle piece for a component, a spark for a vulnerability, a
  pair of scales for a license. The box the icon sits in also carries `data-kind` and `data-id`, which is
  how the client knows which API to ask for a node's details; a copy carries the id of the component it is
  a copy of. The icon goes in front of the line that names the node, so a copy shows
  `<<copy N/M>>` on its own line and the icon beside the name below it. The icons are SVGs served with the
  client from `server/src/main/resources/static/icons`, referenced from the label by a relative path and sized in
  `em`, so they grow with the font of the figure.
- Vulnerabilities are round nodes, and they hang off **components only, never off duplicated components**.
  A vulnerability affects a component, so it is drawn once, under the first node of that component that is
  not a duplicate -- also when the SBOM recorded it against a duplicated entry, and also when the figure
  reaches a duplicate of the component first. The rule is enforced in the domain model, so it holds for
  `/tree` and the details APIs as well.
- Every node the document locates carries as `data-loc` where in the SBOM source document it was defined,
  in the form `/source` takes as its `lines` parameter (`19-28`, `19-28,38-47`). A component carries every
  entry the document has for it, a license the declaration made by the component it hangs off, and a copy
  carries what the component itself carries. See *Where a node was defined* below.
- Every node that sbomble can find a page for carries it as `data-link`, and no node carries a mermaid
  `click` directive: a click selects a node in the client, whatever kind it is, and the page is offered by
  the menu a right click opens. A click directive would make the node a link, which takes the click.
- Node and rank spacing and the font size grow with the size of the figure, and mermaid's fit-to-container
  scaling is off, so a large graph stays legible when it is zoomed to fit.

## Design

### Domain model

- `Component`, `Vulnerability` and `License` all extend `Node`, which holds the `id`, the properties, and
  the `Location`s -- where in the SBOM source document the node was defined, see *Where a node was
  defined* below.
  Properties are everything that is part of the SBOM but not represented as a relationship; they are kept
  in a `LinkedHashMap`, so the order of the SBOM document is retained.
- Ids are taken from established schemes and never from the ids an SBOM tool assigned (`bom-ref`,
  `SPDXID`, generated UUIDs): purl before CPE for components, CVE before advisory id for vulnerabilities,
  short names for licenses (see `LicenseDictionary`, which maps the various spellings of a license to one
  short name). If no such id is available an id is generated with the prefix `pseudoid:`.
- A generated id is *not* an identity -- it only says the document gave the component neither a purl nor a
  CPE -- so it is made unique per entry (`pseudoid:component:pom.xml`, `pseudoid:component:pom.xml:2`)
  rather than being deduplicated. Two components a document does not identify are two components, even
  when they have the same name.
- `DuplicatedComponent` is created when a component is imported for an id that is already known. It keeps
  the properties of the entry it was imported from, has a `duplicateNumber` starting at 1, and derives
  `duplicateCount` from the component it duplicates -- so `duplicateCount` is always greater than
  `duplicateNumber`.
- A `DomainModel` represents exactly **one** SBOM, and importing a second document into it is rejected.
  This keeps deduplication scoped to a document: a duplicated component always means that *this* document
  lists a component more than once -- a defect of the document -- and never the ordinary situation of two
  documents describing the same component. Comparing or merging documents is deliberately not a side
  effect of loading them.
- The root of an SBOM is a `Component`. If a document has no root (CycloneDX without a
  `metadata.component`, SPDX without a `DESCRIBES` relationship), one is generated, and components that
  are not reachable from the root are attached to it, so that the tree exposes everything the document
  contains.
- A dependency is an edge with a kind. `Component.getDependencyEdges()` is the edges, each a `Dependency`
  of the target and the kind the document stated; `getDependencies()` is the targets, each one once. A
  document that states two kinds for one dependency -- a library depended on for testing and at runtime --
  records two edges and one dependency.
- The kind reads from the dependent component to the target, so a parser flips an inverse SPDX
  relationship (`DEPENDENCY_OF`, `CONTAINED_BY`, `OPTIONAL_COMPONENT_OF`) and names the kind for that
  direction. The two tables in `SpdxParser` hold the mapping, which is where kinds such as `BUILD` and
  `OPTIONAL_CONTAINS` come from: SPDX states those relationships in one direction only. A CycloneDX
  `dependsOn` is `DEPENDS_ON` and a nested component is `CONTAINS`, so both formats state the same kind
  for the same assertion. The edge `attachOrphans` adds to reach a component the document leaves
  unreachable is `UNSPECIFIED`.
- What the document says about itself is a `Metadata` of the `Sbom`, not properties of it -- see
  *Metadata* above.
- Vulnerabilities are attached to components, not to duplicates: `DuplicatedComponent.addVulnerability`
  hands the vulnerability to the component it duplicates, so `duplicate.getVulnerabilities()` is always
  empty and a vulnerability affects a component once, however often a document lists that component.
  Licenses are the exception and stay with the entry that declared them, because two entries for the same
  component can declare different licenses and that difference is worth seeing.
- Nodes use identity semantics for `equals` / `hashCode`: a `DuplicatedComponent` shares its id with the
  component it duplicates, so id based equality would merge nodes the model wants to keep apart.

### Parsing

`io.sbomble.SBOMParser` detects the format and delegates to `io.sbomble.sbom.CycloneDXParser` (CycloneDX
1.2 - 1.6, JSON and XML) and `io.sbomble.sbom.SpdxParser` (SPDX 2.2 / 2.3, JSON). The XML serialisation of
CycloneDX is converted into the equivalent JSON representation first
(`io.sbomble.sbom.CycloneDXXmlConverter`), so that one parser handles both serialisations. External entity
resolution is disabled when XML is parsed.

SPDX 2.x has no vulnerability model; vulnerabilities are recovered from external references in the
`SECURITY` category if the reference contains a CVE or an advisory id. SPDX 3.x and the SPDX tag-value
serialisation are rejected with an explanatory message.

### Reading the license field

The license field of a component is supposed to hold an SPDX expression, and often holds the name a
project gave its license instead. Those names contain the words and the punctuation the SPDX grammar uses
as operators, so reading a name as an expression breaks it into pieces that are not licenses --
`example-sboms/daleq.json` used to yield fourteen licenses, among them `Version 2.0`, `"Revised" License`
and `--- []`, where the document names seven.

`io.sbomble.sbom.LicenseExpressions` splits the field, `io.sbomble.model.LicenseDictionary` decides which
license each part names. The rules, each of them taken from a document in `example-sboms`:

- **Only the upper case operators separate licenses.** The SPDX grammar writes `AND` and `OR` in upper
  case, so `BSD 3-Clause "New" or "Revised" License` is one license -- the lower case "or" is part of the
  name. An expression written in lower case throughout is still read as one, as long as its operands are
  single words (`mit or apache-2.0`). Parentheses that group the operands of an expression are not part of
  a license; `WITH` exceptions stay with the license they apply to.
- **A version is not a license.** `The Apache License, Version 2.0` arrives as
  `The Apache License OR  Version 2.0`, because the comma of the name was written as an operator upstream.
  An operand that only says which version is meant is joined back to the license before it.
- **Something without a letter is not a license.** `--- []` -- an empty YAML list that a tool wrote into
  the field -- names nothing, and nothing is recorded for it. The same holds for a license *object* whose
  name is not a name; if it carries a url, the license is kept and known by that url.

The dictionary then reads a name up to case, quotes, and the separators a version is written with
(`Eclipse Public License v2.0`, `Eclipse Public License - v 2.0` and `EPL-2.0` are one license), accepts
an SPDX id a long name carries in parentheses (`... License (BSD-3-Clause)`), and ignores a leading
article (`The BSD License`). A license it does not know keeps the name it is written under -- daleq's
`Unicode/ICU License` and `GNU Lesser General Public License` (which names no version, so it cannot be
resolved to an SPDX id) are reported as they are written rather than forced into something.

`LicensesTest` holds the regressions: every string above, the licenses of daleq, and an invariant over
every document in `server/src/test/resources` -- what is imported names a license.

### Indexing

`io.sbomble.Indexer` traverses the model from the roots of the imported SBOMs and builds the central
index: components (excluding duplicated components), vulnerabilities and licenses, each keyed by id, plus
the duplicates of each id and the inverse of the dependency relationship (`indexDependents`). The index is
rebuilt after every import.

### The tree

The dependency graph is a graph, not a tree: a component can be reached over several paths, and there can
be cycles. `/tree` therefore expands a component the first time it occurs and reports further occurrences
as `"expanded": false` (use `?expand=full` for the fully expanded tree, bounded by
`sbomble.tree-max-nodes`). Components that are their own transitive dependency are reported as
`"circular": true`.

### Data providers

`io.sbomble.spi` is the service provider interface, released as `sbomble-spi` (see *Modules* above).
`io.sbomble.spi.Services` loads the implementations
once and keeps the ones that were available. `io.sbomble.api.NodeProperties` asks them about a node and
turns what they answer into the `properties` of a response.

The providers of `io.sbomble.spi.sbom` answer from the document -- the fields it records for a node and
the relationships it puts the node in, and nothing sbomble derived. `io.sbomble.api.Nodes` is left with
the envelope (`id`, `type`, `properties`), the short references one node makes to another, and the
listings. The service loader constructs the providers, so they are not part of the object graph the
server is wired from and cannot be given the model:
`io.sbomble.model.CurrentSbom` is how they reach it -- `SbomService` publishes the index of the document
it loaded, and they read it. It is the one global of the server, and it exists so that the SPI does not
have to be widened for the sake of the providers that happen to run in this process.

### Logging

slf4j with a logback configuration in `server/src/main/resources/logback.xml` (console appender), with one logger
per part of the server: `io.sbomble.API` (REST calls, debug), `io.sbomble.SbomService` (which document was
loaded and when it was let go of, info), `io.sbomble.SBOMParser` (parsing, info, also
used by the format specific parsers), `io.sbomble.Indexer` (indexing, info) and
`io.sbomble.MermaidGenerator` (rendering, info), `io.sbomble.spi.Services` (which data providers were
loaded, info) and `io.sbomble.api.NodeProperties` (a provider that failed or timed out, warn). Error
handlers log at the error level, including stack traces.

## Tests

```
mvn test
```

JUnit 5, with separate tests for the main parts (`APITest`, `SBOMParserTest`, `IndexerTest`,
`MermaidGeneratorTest`) and for each SBOM format (`CycloneDXParserTest`, `SpdxParserTest`), plus
`DomainModelTest` for the deduplication rules, `MetadataTest` for the metadata of every SBOM in
`server/src/test/resources`, `LinkResolverTest` for the urls found for the nodes of every one of them,
`LicensesTest` for the way license fields are read, `ScopesTest` for the rules that decide which
components are test dependencies, `IdsTest` for the rules that assign ids, `NodePropertiesTest` for the
way the providers are asked and what happens when one of them does not answer,
`SbomDataProviderTest` for the providers that answer from the document, `LocationTest` (in the spi module)
for the range of lines a node records and the form it is written in, `LocationsTest` for the lines read off
every document of the corpus -- pinned for `duplicates-cyclonedx-1.6.json`, and as invariants for the rest:
everything a document declares is located, inside the document, and no two entries for an id are in the
same place -- and `SourceRendererTest` for the page `/source` serves. The
SBOMs used by the tests, where they come from and how they were validated are described in
`server/src/test/resources/testdata.md`.

## Not done yet

- Comparing SBOMs -- the same artifact described by different tools, or by the same tool over time. This
  needs an explicit compare API with its own semantics, not a shared model, for the reason given under
  *Domain model* above.
- SPDX 3.x, and the SPDX tag-value serialisation.

## Plugin Development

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

// run sbomble with plugin(s)
cd ..
java -Dloader.path=ext -jar server/target/sbomble.jar example-sboms/daleq.json
```

An analysis is a plugin of the same kind: `io.sbomble.spi.Analysis` with its own `META-INF/services`
entry, built and deployed exactly as above. The example plugin carries one of each.

`mvn install` at the root installs the SPI, the server and the plugins; a plugin developed outside this repository resolves
`sbomble-spi` from GitHub Packages instead and needs no local build of sbomble at all. The scope of the
dependency is `provided`: the server brings the interface with it, and a plugin that bundled its own copy
would implement interfaces the server does not recognise.

## License

sbomble is licensed under the Apache License, Version 2.0: see LICENSE. NOTICE lists the third-party
work it includes, and the data the plugins bundle, with their licenses.
