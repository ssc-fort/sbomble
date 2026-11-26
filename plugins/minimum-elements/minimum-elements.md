## minimum-elements — the CISA minimum elements present in a document

An analysis plugin that reports which minimum elements a document is missing. The minimum elements
are the seventeen data fields in Appendix A of *2026 Minimum Elements for a Software Bill of
Materials (SBOM)*. CISA published it with eighteen co-authoring agencies, including NCSC-NZ. It
replaces the 2021 NTIA list.

The plugin reads the document only. It uses no network, no other service and no data resource.

`MinimumElementsAnalysis`, id `minimum-elements`, name `Minimum Element Compliance`. No dependency
on another service.

The service is never unavailable.

Form options: `{ "includeTests": false }`.

### The elements

Nine are document elements, checked once. Eight are component elements, checked on every audited
component. The kind of a finding is the element name, lower case and hyphenated.

| element | kind | CycloneDX | SPDX | in the model |
| --- | --- | --- | --- | --- |
| SBOM Author | `sbom-author` | `metadata.authors`, `metadata.manufacturer` | `creationInfo.creators` | `Metadata.get` |
| SBOM Author Signature | `sbom-author-signature` | `signature` | none | `Metadata.get` |
| SBOM Data Format Name | `sbom-data-format-name` | `bomFormat` | `spdxVersion` | `Sbom.getFormat` |
| SBOM Data Format Version | `sbom-data-format-version` | `specVersion` | `spdxVersion` | `Sbom.getSpecVersion` |
| SBOM Generation Context | `sbom-generation-context` | `metadata.lifecycles` | none | `Metadata.get` |
| SBOM Timestamp | `sbom-timestamp` | `metadata.timestamp` | `creationInfo.created` | `Metadata.getCreated` |
| SBOM Tool Name | `sbom-tool-name` | `metadata.tools` | `creationInfo.creators` | `Metadata.getTools` |
| SBOM Tool Version | `sbom-tool-version` | `metadata.tools` | `creationInfo.creators` | `Metadata.getTools` |
| SBOM Version | `sbom-version` | `version` | none | `Metadata.get` |
| Component Name | `component-name` | `name` | `name` | `Component.getName` |
| Component Version | `component-version` | `version` | `versionInfo` | `Component.getVersion` |
| Component Identifiers | `component-identifiers` | `purl`, `cpe` | `externalRefs` | `purl`/`cpe` properties |
| Component Hash Algorithm | `component-hash-algorithm` | `hashes[].alg` | `checksums[].algorithm` | `hashes`/`checksums` properties |
| Component Hash Value | `component-hash-value` | `hashes[].content` | `checksums[].checksumValue` | as above |
| Component License | `component-license` | `licenses` | `licenseDeclared`, `licenseConcluded` | `Component.getLicenses` |
| Component Producer | `component-producer` | `supplier`, `author`, `publisher` | `supplier`, `originator` | properties |
| Component Dependency Relationship | `component-dependency-relationship` | `dependencies` | `relationships` | `Component.getDependencyEdges` |

Every field above survives parsing:

- `Json.copyProperties` keeps a component's fields, as nested maps where the field was an object.
  It skips `licenses`, `components` and `vulnerabilities` (CycloneDX) and `licenseConcluded` and
  `licenseDeclared` (SPDX)
- `importMetadata` keeps every document field except the nine the domain model represents. So
  `metadata.lifecycles` is `Metadata.get("metadata", "lifecycles")`

An element is present if it has a non-blank value. A hash is present only if both the
algorithm and the value are. So the two hash kinds are always reported together.

### Input

- the document elements: `Sbom.getMetadata()`
- the component elements: the components of `Sbom.getImportedComponents()`, skipping duplicates,
  placeholders and test components unless `includeTests` is set. The root component is checked like
  any other

### Findings

One finding per missing element, in the order of the table above.

- a document element: `nodes` is the SBOM. `ERROR`
- a component element: `nodes` are the components missing it, and `values.components` is how many.
  `ERROR`
- `not-expressible`: the elements the document's format has no field for, listed in `values.elements`.
  `INFO`

An element present in every audited component is not reported. A compliant document returns no
findings.

SPDX 2.x has no field for `SBOM Version`, `SBOM Author Signature` or `SBOM Generation Context`. In
an SPDX document they are reported as `not-expressible`, not as missing.

`Component Dependency Relationship` is present if the document states at least one relationship. It
is not checked per component, because the model loses an edge stated on a second listing of a purl
(sbomble's open node decision).

### NOASSERTION

`NOASSERTION` and `NONE` are read as no licence. `LicenseExpressions` returns no licence for either.
So a component that asserted nothing looks the same as one that said nothing.

`component-license` is reported missing wherever the component has no licence node.
`LicenseDictionary` also registers `NOASSERTION` as a short name, so check which path a document
takes before relying on either.

### Known issues

- SBOM Author (SPDX): any entry in `creationInfo.creators` counts, including `Tool:` entries. A
  document whose only creator is a tool is reported as having an author
- Component Producer (CycloneDX 1.6): `authors` and `manufacturer` are not checked, only `author`.
  A component that names its producer in either is reported as missing one

### Limits

- the practices and processes the CISA document also requires (e.g. depth, known unknowns,
  distribution and delivery, frequency, access control, accommodation of mistakes) are not checked
- only presence is checked, not correctness. we could verify dependencies against an external source (e.g. deps.dev or published manifests)
- a hash is not checked against the artefact, and the algorithm is not checked for being sound
- file and snippet level data is not read. sbomble models packages
