# The server's API

What the sbomble server answers over HTTP, and what it serves about the SBOM that is loaded.

## The two states

The server is either **empty** (no SBOM) or **loaded** (exactly one SBOM). It starts empty unless an SBOM
was given on the command line. `POST /sbom` moves it to loaded and replaces the document if one was already
there, `DELETE /sbom` moves it back to empty, and an import that fails leaves the current state untouched.
`GET /sbom` tells a client which state the server is in: 200 with the document metadata, or 404.

While the server is empty, endpoints that need an SBOM (`/tree`, `/sbom`, the node lookups) answer 404;
`/tree` and `/sbom` add `"state": "empty"` so a client can distinguish "nothing loaded" from "no such
node". The listing endpoints are well defined in both states and simply return nothing.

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
| `GET /components/{purlOrCPE}` | what is known about a component: `id`, `type`, `location` and the answers of the data providers, see [Data providers](plugins.md#data-providers) and *Where a node was defined* below. 404 if there is no component with this id |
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
