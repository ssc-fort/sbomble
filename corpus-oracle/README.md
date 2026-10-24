# Corpus oracle

Purpose of this is to use corpus of sbom's from [1] to improve sbomble's robustness to defects/unexpected inputs.

## Approach

- If a reference implementation accepts an SBOM from the corpus, sbomble should also accept it. this is part of the test suite
- A report which lists where sbomble accepts but the reference implementation rejects, for an investigation leading to responses
- Equivalence test. Does sbomble read and model the same information the reference implementations do (e.g. component counts/identifiers, vulnerabilities, relationships .. etc)
- Report license information from the corpus and identify repairs

## Observations
- Limits: only JSON files in the corpus (note: sbomble is  json only), sbom standard versions, only three ecosystems (notably npm not in), source code only
- sbomble accepts all documents that the reference implemmentations accept
- sbomble accepts 2,656 that they reject
  - 2,552 cdx#ort#*.json a corpus methodology defect. transforming xml to json and the result does not parse. ACTION: remove these from corpus OR (reject based on finding empty set of components and no spec, in these cases rejecting is as good as or better than presenting an empty sbom)
  - 72 packages that cannot be resolved where sbomble drops the edge
  - 28 file ID collisions, which sbomble does not use
  - 4 license name collisions
  - potential ACTION: report provenance for all repairs so that deviations in behaviour from the reference implementations can be reconciled
- license data  
  - 59% of values record nothing (NOASSERTION, NONE). of the rest, 99.5% either conform or repair to an
  identifier the SPDX license list holds
  - all 66 license.id values in the corpus are valid spdx identifiers. sbomble does not check that field. ACTION: sbomble could, and report where it does not
  - repairs are almost all name to identifier on CycloneDX `license.name`, which is free text by design. The dictionary resolves 9,880 occurrences and misses 9,414
  - `LicenseRef-` is created per spelling of a name: 6 refs for Apache-2.0, 15,500 occurrences, syft
  - `X AND NOASSERTION` is not an expression. NOASSERTION is not allowed in expressions. 753
  occurrences from ort, gh-sbom, sbom-tool. sbomble drops the operand and keeps the rest, which is the right thing to do but misses "other licences", which may have been the semantics of the tools where they used NOASSERTION
  - PyPI classifier segments written as licenses (`OSI Approved`, `Public Domain`, `Dual License`): 734
  occurrences, cdxgen. `OTHER` for the same purpose: 203, gh-sbom and sbom-tool
  - a url written into `license.name`: 1,100 occurrences, syft. the list's seeAlso resolves these. so they can be recovered
  - no package in the corpus states both licenseConcluded and licenseDeclared, so merging them into one relationship (what sbomble does) loses nothing  for the corpus
  - 0.61% of documents hold two spellings of one license. across the corpus 185 of 890 licenses are a
  spelling of another, which is a measurement artefact rather than clutter a reader sees
  - ACTION: generate the name to identifier map from the license list rather than the 25 entry table;
  resolve a url through seeAlso; stop reading a deprecated id as `-only`, which asserts what the
  document did not say
- relationships:
  - 10,265,110 have a file or a snippet as an end, which sbomble does not model. ort and sbom-tool write
  them as `hasFiles`, which the SPDX library renders as `CONTAINS`
  - 228,706 are containment between two packages and are read as a dependency, which is not what the
  standards say. all of them are syft's `CONTAINS`
  - 18,409 are `DESCRIBES`, held as the root of the SBOM rather than as an edge. a document that
  describes several elements keeps one root. ACTION: decide what to do with multiple describes
  - 17,392 point at a reference the document does not declare, all cdxgen `dependsOn` from a synthetic
  source such as `pkg:pypi/app@latest`. sbomble resolves these to a placeholder component and keeps the
  edge; the reference implementation has no component for them
  - 9,260 are dropped for their type alone, all ort `GENERATED_FROM`
  - 1,601 are nested components of a document that also states a `dependencies` graph, which the
  CycloneDX parser then ignores. 2 cdxgen documents
  - 107 are stated from a component to itself and are dropped.
  - all edges in the right direction and all accounted for
  - 70,294 edges sbomble holds are stated by no relationship: `attachOrphans` attaches whatever the
  document left unreachable from its root. cdxgen 41,102, syft 18,788, ort 10,404
  - ACTION: model containment as its own relationship; read nesting whether or not dependencies are stated.

# Issue

- oom on sbom's larger than 2GB. on the corpus the largest file is less than 1GB
- use validate instead of parse with the reference implementations to determine accept/reject

## Instructions
First, download the corpus. Note after the download, this will delete the malformed 40.7GB sbom generated by sbom-tool.

```bash
./corpus-oracle/fetch-corpus.sh
```
To run the tests:
```bash
mvn -Pcorpus test -Dcorpus=$(pwd)/corpus-oracle/corpus
```


## References
1. Wang et al. *... Adherence Gap between Standards and Tools in SBOM* [acm dl](https://dl.acm.org/doi/epdf/10.1145/3788692)
