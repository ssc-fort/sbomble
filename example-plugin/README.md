# sbomble example plugin

A plugin for [sbomble](../README.md): three data providers that make their answers up. It is here so that
the plugin mechanism can be tried without a backend, and so that a real plugin has something to copy.

It is **not** part of the sbomble build. `mvn -B package` at the root of sbomble does not build it, and
nothing in sbomble depends on it. That is the point: a plugin is a separate artifact, released on its own
schedule and under its own licence, and it is never merged into `sbomble.jar`.

## What is in it

| | |
|---|---|
| `ExampleDataProvider` | what the three share: `init`, `close`, and an answer built from the id, the document and the settings |
| `ExampleComponentDataProvider` | id `dummy-comp`, asked about a purl or a CPE |
| `ExampleLicenseDataProvider` | id `dummy-lic`, asked about a license short name |
| `ExampleVulnerabilityDataProvider` | id `dummy-vul`, asked about a CVE or an advisory id |
| `src/main/resources/META-INF/services/…` | one file per interface, naming the class that implements it. **Without these the jar is just a jar**: this is what the service loader reads. |

## Build and install

The plugin compiles against **`io.github.jensdietrich:sbomble-spi`** -- `io.sbomble.spi` and the
`io.sbomble.model` types its methods speak in -- with scope `provided`. That one dependency has to be
resolvable before `mvn package` will get anywhere; nothing else is needed, and in particular the server
itself is *not* a dependency of a plugin.

### Satisfying the dependency

**From a local build of sbomble.** The simplest route, and the only one that works for a version that has
not been released yet:

```
cd ..            # the root of the sbomble repository
mvn install      # installs sbomble-spi (and sbomble-server) into ~/.m2
```

`mvn install` at the root installs both modules. `mvn -pl spi install` installs only `sbomble-spi`, which
is all a plugin needs and is quicker.

**From GitHub Packages.** For a plugin kept outside this repository there is no sbomble checkout to build,
and the released artifact is resolved from the repository declared in `pom.xml`:

```xml
<repository>
  <id>github</id>
  <url>https://maven.pkg.github.com/ssc-fort/sbomble</url>
</repository>
```

GitHub Packages requires authentication even for a public package, so add a matching `<server>` to
`~/.m2/settings.xml` with a personal access token that has the `read:packages` scope:

```xml
<settings>
  <servers>
    <server>
      <id>github</id>
      <username>your-github-username</username>
      <password>ghp_your_token_with_read_packages</password>
    </server>
  </servers>
</settings>
```

The `<id>` must be `github`, matching the `<id>` of the repository in `pom.xml`. Without this, resolution
fails with a 401 and Maven reports the artifact as missing.

Set `sbomble.spi.version` in `pom.xml` to the version of the server the plugin is to run in. The SPI is
what the two agree on, so a plugin built against `sbomble-spi` 0.0.7 belongs in a `sbomble-server` 0.0.7.

### Building

```
cd example-plugin
mvn package
cp target/sbomble-example-plugin.jar ../ext/
```

Then start sbomble and look at the log:

```
INFO io.sbomble.spi.Services - service dummy-comp (io.sbomble.example.ExampleComponentDataProvider) is available: Example (components)
```

`GET /services` lists it, and the details of any component now carry a second block headed
*Example (components)* beside the *SBOM* one.

## What it demonstrates

- **A plugin is given a `Context`, and nothing else.** The service loader constructs it with a no-argument
  constructor, so `init(Context)` is the only thing it is handed. Keep it: it stays valid for the life of
  the service.
- **Settings.** `context.setting("greeting")` reads `sbomble.service.dummy-comp.greeting`. The id of the
  service is the middle part, so two plugins cannot read each other's configuration. Try:
  ```
  java -Dsbomble.service.dummy-comp.greeting=hello -jar sbomble.jar my-sbom.json
  ```
  and the value appears in the block.
- **Switching a service off without removing the jar.** `init` throws `ServiceUnavailableException` when
  `sbomble.service.<id>.enabled=false`, and the server logs the reason and carries on without it:
  ```
  java -Dsbomble.service.dummy-lic.enabled=false -jar sbomble.jar my-sbom.json
  ```
- **Reading the document.** `context.document()` is the SBOM as it arrived: name, media type and bytes.
  A plugin can parse it its own way, or ignore it, which most will, because an id is a purl or a CVE and
  means the same thing everywhere. Note what is *not* offered: the domain model of the server. That is
  what keeps a plugin buildable against the SPI alone.
- **A short `name()`, a long `about()`.** The name heads the plugin's block in the client and sits beside
  the other providers; the description belongs in `about()`, which `GET /services` carries.

## Writing your own

Copy this project, then:

1. Choose an id. It keys your block in the API and namespaces your settings, so make it yours:
   `osv`, `depsdev`, `mycorp-inventory`. Two services of the same kind must not share one.
2. Put your classes in **your own package**, not in `io.sbomble.*`. Everything in the extensions
   directory shares one class loader with the server.
3. Keep the `sbomble-spi` dependency `provided`. The server brings the SPI with it; a plugin that
   bundled its own copy would implement interfaces the server does not recognise.
4. Do not repackage as an executable jar. A plugin is a plain jar with classes and a `META-INF/services`
   entry.
5. If you need libraries the server also uses, shade them under a relocated package. See the note in
   `pom.xml`.
6. Ship a `LICENSE`. A plugin is distributed separately and its terms are its own; see *Extensions* in
   the sbomble README for which licences can share a distribution and which cannot.
