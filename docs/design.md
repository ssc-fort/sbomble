# Design

How the server is built inside: the domain model, parsing, indexing and logging, the tests, and what is not done yet.

## Domain model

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
  [Metadata](api.md#metadata).
- Vulnerabilities are attached to components, not to duplicates: `DuplicatedComponent.addVulnerability`
  hands the vulnerability to the component it duplicates, so `duplicate.getVulnerabilities()` is always
  empty and a vulnerability affects a component once, however often a document lists that component.
  Licenses are the exception and stay with the entry that declared them, because two entries for the same
  component can declare different licenses and that difference is worth seeing.
- Nodes use identity semantics for `equals` / `hashCode`: a `DuplicatedComponent` shares its id with the
  component it duplicates, so id based equality would merge nodes the model wants to keep apart.

## Parsing

`io.sbomble.SBOMParser` detects the format and delegates to `io.sbomble.sbom.CycloneDXParser` (CycloneDX
1.2 - 1.6, JSON and XML) and `io.sbomble.sbom.SpdxParser` (SPDX 2.2 / 2.3, JSON). The XML serialisation of
CycloneDX is converted into the equivalent JSON representation first
(`io.sbomble.sbom.CycloneDXXmlConverter`), so that one parser handles both serialisations. External entity
resolution is disabled when XML is parsed.

SPDX 2.x has no vulnerability model; vulnerabilities are recovered from external references in the
`SECURITY` category if the reference contains a CVE or an advisory id. SPDX 3.x and the SPDX tag-value
serialisation are rejected with an explanatory message.

## Reading the license field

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

## Indexing

`io.sbomble.Indexer` traverses the model from the roots of the imported SBOMs and builds the central
index: components (excluding duplicated components), vulnerabilities and licenses, each keyed by id, plus
the duplicates of each id and the inverse of the dependency relationship (`indexDependents`). The index is
rebuilt after every import.

## The tree

The dependency graph is a graph, not a tree: a component can be reached over several paths, and there can
be cycles. `/tree` therefore expands a component the first time it occurs and reports further occurrences
as `"expanded": false` (use `?expand=full` for the fully expanded tree, bounded by
`sbomble.tree-max-nodes`). Components that are their own transitive dependency are reported as
`"circular": true`.

## Data providers

`io.sbomble.spi` is the service provider interface, released as `sbomble-spi` (see [Modules](../README.md#modules)).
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

## Logging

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
