# sbomble plugins

The plugins of sbomble, one Maven module and one jar each. A plugin provides data about components,
licenses or vulnerabilities, runs analyses over the SBOM that is loaded, or both: a plugin that provides
data also holds the analyses that use it.

The plugins are built with sbomble, against the SPI of the same build, and are not released with the SPI
and the server (see `pom.xml`).

## The plugins

| module | provides | analyses |
| --- | --- | --- |
| `ecosystems` | component data from [ecosyste.ms](https://ecosyste.ms) (`ecosystems`) | [project-health](ecosystems/project-health.md), [upgradeability](ecosystems/upgradeability.md) |
| `reproducible-central` | whether a Maven artifact was rebuilt by [Reproducible Central](https://github.com/jvm-repo-rebuild/reproducible-central) (`reproducible-central`) | [reproducibility](reproducible-central/reproducibility.md) |
| `vulnerabilities` | vulnerability data from the GitHub Advisory Database (`ghsa`) and the CISA KEV catalog (`kev`) | [known-exploited](vulnerabilities/known-exploited.md) |
| `spdx-licenses` | license data from the [SPDX license list](https://github.com/spdx/license-list-data) | none |
| `license-audit` | nothing | [license-audit](license-audit/license-audit.md) |
| `minimum-elements` | nothing | [minimum-elements](minimum-elements/minimum-elements.md) |
| `functionalities` | the functionalities a Maven, npm or PyPI package uses, from static analysis of its code (`io.sbomble.plugin.classification.ComponentClassificationProvider`) | [unexpected-functionalities](functionalities/README.md#unexpected-functionality-analysis) |

Each module's README says more about its data provider.

## What each analysis reports

| analysis | what it reports | options |
| --- | --- | --- |
| [license-audit](license-audit/license-audit.md) | a table per license category, families, unidentified, deprecated and unlisted SPDX ids, and the components with no license | `includeTests`, `unknownIsAnError`, `reportUnlicensed` |
| [minimum-elements](minimum-elements/minimum-elements.md) | which of the seventeen CISA minimum elements the document is missing | `includeTests` |
| [upgradeability](ecosystems/upgradeability.md) | a table per size of version jump, from the declared version to the latest release upstream | `includeTests`, `reportCurrent` |
| [project-health](ecosystems/project-health.md) | release dates, maintainers, dependents, stars and advisories per component, with findings for stale, archived and unmaintained packages | `includeTests`, `staleAfterMonths` |
| [reproducibility](reproducible-central/reproducibility.md) | a table each of the components not reproduced, reproduced and not checked, with a link to the comparison record | `includeTests` |
| [known-exploited](vulnerabilities/known-exploited.md) | the vulnerabilities the document states that are in the CISA KEV catalog, with when they were added and the due date | `includeTests` |
| [unexpected-functionalities](functionalities/README.md#unexpected-functionality-analysis) | the dependencies that use a functionality you selected as unexpected, with the callsites and a dependency path, and the dependencies that could not be assessed | `categories`, `includeTests` |

Results are served at `analysis/<id>/md` and `analysis/<id>/json`.

## Data

The data a provider bundles is not in this repository, except the SPDX license data: it is fetched into
the module's `src/main/resources` by the module's `fetch-data` script. To fetch the data of every plugin:

```
python3 scripts/fetch-data.py
```

A plugin built without its data still builds. Its provider says it is unavailable when the server starts,
and the analyses that need it are dropped. The ecosystems plugin is the exception: its bundled data is a
cache, and without it every query goes to the ecosyste.ms API.

## Build and run

Requirements: Java 17 or later, Maven, Python 3, git, and bash, curl and tar (for the SPDX license
data). Fetching the data needs network access.

From the root of sbomble:

```
python3 scripts/fetch-data.py
mvn -B package
scripts/install-plugins.sh
java -Dloader.path=ext -jar server/target/sbomble.jar <document>
```

`scripts/install-plugins.sh` copies the plugin jars into `ext/`, creating it if it is not there. It
removes every jar from `ext/` first and lists them, so the server loads exactly the plugins of this build.
To keep jars that are not from this build, such as a plugin of your own, run it with `--keep`: it then
removes only other versions of this build's plugins. Without `-Dloader.path=ext` the server loads no
plugins.

The plugins used to be built in repositories of their own, under other names. With `--keep`, remove those
jars from `ext/` by hand, or the server loads the same providers and analyses twice:

| old jar | replaced by |
| --- | --- |
| `sbomble-ecosystems-component-data-*.jar`, `sbomble-project-health-*.jar`, `sbomble-upgradeability-*.jar` | `sbomble-ecosystems-*.jar` |
| `sbomble-reproduciblecentral-data-*.jar`, `sbomble-reproducibility-*.jar` | `sbomble-reproducible-central-*.jar` |
| `sbomble-vulnerability-data-*.jar`, `sbomble-known-exploited-*.jar` | `sbomble-vulnerabilities-*.jar` |
| `sbomble-spdx-license-index-*.jar` | `sbomble-spdx-licenses-*.jar` |
| `sbomble-component-classification-*.jar` | `sbomble-functionalities-*.jar` |

To build one plugin and the SPI it needs: `mvn -pl plugins/<module> -am package`.

## License categories

`license-categories.tsv`, which license-audit reads, is generated from the
[ScanCode LicenseDB](https://scancode-licensedb.aboutcode.org/) index (CC-BY-4.0). Regenerate it when the
LicenseDB is updated:

```
python3 plugins/license-audit/scripts/extract-license-categories.py \
    https://scancode-licensedb.aboutcode.org/index.json \
    plugins/license-audit/src/main/resources/io/sbomble/plugin/licenses/license-categories.tsv
```
