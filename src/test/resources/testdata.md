# Test data

The SBOMs used by the tests are in `src/test/resources/sboms`. Some of them were generated with standard
SBOM tools from a real Python environment, the others were written for this project to cover situations
the generated documents do not contain (duplicated components, vulnerabilities, license expressions,
components without a purl or a CPE).

All documents were validated, see [Validation](#validation) below.

## The environment the generated SBOMs describe

A Python 3.11 virtual environment with `flask==2.3.3` and `requests==2.31.0` installed, which pulls in
`blinker`, `certifi`, `charset-normalizer`, `click`, `idna`, `itsdangerous`, `jinja2`, `markupsafe`,
`urllib3` and `werkzeug` -- a small but real dependency graph with transitive dependencies.

## Generated SBOMs

| file | format | tool | source of the tool |
|---|---|---|---|
| `flask-cyclonedx-1.6.json` | CycloneDX 1.6, JSON | `cyclonedx-py 7.3.1` (`cyclonedx-bom`), the official CycloneDX generator for Python | https://pypi.org/project/cyclonedx-bom/ , https://github.com/CycloneDX/cyclonedx-python |
| `flask-cyclonedx-1.6.xml` | CycloneDX 1.6, XML | `cyclonedx-py 7.3.1` | as above |
| `demo-app-cyclonedx-1.6.json` | CycloneDX 1.6, JSON | `cyclonedx-py 7.3.1` | as above |
| `flask-spdx-2.3.json` | SPDX 2.3, JSON | `sbom4python 0.12.6` | https://pypi.org/project/sbom4python/ , https://github.com/anthonyharrison/sbom4python |
| `daleq-cyclonedx-1.6.json` | CycloneDX 1.6, JSON | `cdxgen 12.8.4`, enriched with `grype 0.109.0` and `parlay` | https://github.com/CycloneDX/cdxgen , https://github.com/anchore/grype , https://github.com/snyk-labs/parlay |

Commands used:

```
python3 -m venv target
target/bin/pip install flask==2.3.3 requests==2.31.0

cyclonedx-py environment target/bin/python --of JSON --sv 1.6 --validate -o flask-cyclonedx-1.6.json
cyclonedx-py environment target/bin/python --of XML  --sv 1.6 --validate -o flask-cyclonedx-1.6.xml
cyclonedx-py environment target/bin/python --pyproject demo-app/pyproject.toml --mc-type application \
    --of JSON --sv 1.6 --validate -o demo-app-cyclonedx-1.6.json
sbom4python -m flask --python target/bin/python --use-pip --sbom spdx --format json -o flask-spdx-2.3.json
```

Notes:

- `flask-cyclonedx-1.6.json` / `.xml` describe a bare environment, they have **no** `metadata.component`.
  They exercise the code path in which sbomble generates a root component and attaches the components that
  are not reachable from a root to it.
- `demo-app-cyclonedx-1.6.json` was generated with a `pyproject.toml` for a fictitious application
  `sbomble-demo-app 0.1.0`, so the document has a `metadata.component` -- a root component without a purl,
  for which sbomble assigns a pseudo id.
- `flask-spdx-2.3.json` and the CycloneDX documents use the same purls (e.g. `pkg:pypi/flask@2.3.3`).
  The tests use this to check that a component is *not* reported as duplicated just because two documents
  describe it -- deduplication is scoped to one document.
- `daleq-cyclonedx-1.6.json` is a real SBOM of [daleq](https://github.com/bineq/daleq) (a Maven project),
  provided unmodified. It is the regression fixture for **rewritten references**: the vulnerability
  scanner that enriched the document reports its two findings against
  `pkg:maven/org.jsoup/jsoup@1.22.1?package-id=...&type=jar`, while the component the document declares
  has the purl `pkg:maven/org.jsoup/jsoup@1.22.1?type=jar`. Matching the reference literally drops the
  finding, so references that do not match a component exactly are resolved by their purl coordinates.
  The document also exercises license expressions that are not SPDX ids (`(Apache 2.0)`,
  `(The Apache License OR  Version 2.0)`, `(--- []\n)`).
- `yamf-cyclonedx-1.7.json` is a real SBOM of [yamf](https://github.com/jensdietrich/yamf), a multi module
  Maven project, provided unmodified. It is a large document -- 310 components, 311 dependency
  relationships and 10 vulnerabilities -- and it exercises two things no other fixture does.
  - **A generated id is not an identity.** Its root (`metadata.component`) and its first module are both
    called `pom.xml` and neither has a purl, so both would get the generated id
    `pseudoid:component:pom.xml`. Treating that as one component made the module a duplicate of the root,
    and since a duplicate is drawn as a leaf, the figure collapsed to two nodes and the whole tree --
    every component and every vulnerability -- disappeared. Generated ids are now made unique
    (`...pom.xml`, `...pom.xml:2`).
  - **A component the document lists many times.** Every component carries a fresh UUID `bom-ref`, and
    256 of the 311 entries repeat a purl that is already in the document, so the figure is full of
    `<<copy N/M>>` nodes and the vulnerabilities have to be drawn under the copy that is expanded.
  The figure it produces has the same set of node labels, the same 10 vulnerability nodes and the same
  sizing directive as `cdx-spike/yamf.md`, the figure the prototype produced for this project.
- One edit was applied to `flask-spdx-2.3.json`: `sbom4python` writes
  `creationInfo.licenseListVersion: "3.28.0"`, which the SPDX 2.3 specification does not allow (the version
  is `M.N`). It was changed to `3.28` so that the document validates. Nothing else was modified.

## SBOMs written for this project

| file | format | what it covers |
|---|---|---|
| `duplicates-cyclonedx-1.6.json` | CycloneDX 1.6, JSON | the same purl imported twice (`commons-lang3`), a component without a purl or CPE, a license expression `MIT OR Apache-2.0` |
| `vulnerabilities-cyclonedx-1.6.json` | CycloneDX 1.6, JSON | vulnerabilities with a CVE id, and one that only has a GHSA advisory id; a vulnerability with a GHSA reference where the CVE is preferred as the id; ratings, CWEs and a CPE |
| `duplicates-spdx-2.3.json` | SPDX 2.3, JSON | the same purl imported twice, `DEPENDS_ON` and `DEPENDENCY_OF` relationships, a `LicenseRef` license resolved via `hasExtractedLicensingInfos`, a package without a purl, and a `SECURITY` external reference from which a CVE is recovered |

## Validation

| documents | validated with | result |
|---|---|---|
| all CycloneDX JSON documents, `daleq-cyclonedx-1.6.json` included | `cyclonedx-python-lib 11.12.0`, `JsonStrictValidator(SchemaVersion.V1_6)`, i.e. the official CycloneDX 1.6 JSON schema | valid |
| `flask-cyclonedx-1.6.xml` | `cyclonedx-python-lib 11.12.0`, `XmlValidator(SchemaVersion.V1_6)`, i.e. the official CycloneDX 1.6 XML schema | valid |
| all SPDX documents | `spdx-tools 0.8.5` (`pyspdxtools -i <file>`), the reference implementation of the SPDX Java/Python tooling | valid |

The validation can be repeated with:

```
pip install cyclonedx-bom spdx-tools

python - <<'PY'
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.validation.xml import XmlValidator
from cyclonedx.schema import SchemaVersion
import glob
for f in glob.glob('sboms/*cyclonedx*.json'):
    print(f, JsonStrictValidator(SchemaVersion.V1_6).validate_str(open(f).read()) or 'valid')
for f in glob.glob('sboms/*cyclonedx*.xml'):
    print(f, XmlValidator(SchemaVersion.V1_6).validate_str(open(f).read()) or 'valid')
PY

for f in sboms/*spdx*.json ; do pyspdxtools -i $f && echo "$f valid" ; done
```
