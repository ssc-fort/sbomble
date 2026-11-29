# sbomble

A web based tool to view and analyse SBOMs: a server that imports CycloneDX and SPDX documents into a
domain model, and a web client that renders the model as a mermaid dependency graph.

## Build and run

From the root of sbomble:

```
python3 scripts/fetch-data.py
mvn -B package
scripts/install-plugins.sh
java -Dloader.path=ext -jar server/target/sbomble.jar [sbom-file]
```

1. `scripts/fetch-data.py` fetches the data the plugins bundle into their jars.
2. `mvn -B package` builds the SPI, the server and the plugins, and runs the tests.
3. `scripts/install-plugins.sh` copies the plugin jars into `ext/`, the folder the server loads plugins from.
4. `java -Dloader.path=ext -jar …` starts the server with those plugins. Without `-Dloader.path=ext` it
   starts without any.

Then open the client:

**http://localhost:8080/**

[plugins/README.md](plugins/README.md#build-and-run) has the details: what the steps need (Java 17 or later,
Maven, Python 3, git, bash, curl, tar, network access), the data the plugins bundle, and the options of
the install script.

`mvn package` builds `server/target/sbomble.jar`, an executable jar that contains all dependencies and the
client. The server runs on `localhost:8080` by default, the port and the application name are configured
in `server/src/main/resources/application.properties`.

### Modules

```
.         io.github.ssc-fort:sbomble-parent -- the aggregator, packaging pom. Builds nothing of its
          own; `mvn package` and `mvn install` here build the modules below.
spi/      io.github.ssc-fort:sbomble-spi -- io.sbomble.spi and the io.sbomble.model types its
          methods speak in. A plain library, slf4j its only dependency, knows nothing of the server.
          This is what a plugin is built against.
server/   io.github.ssc-fort:sbomble-server -- the server. Depends on sbomble-spi, and holds
          io.sbomble.spi.sbom, the providers that answer from the document, which are implementations
          of the interface rather than part of it.
plugins/  io.github.ssc-fort:sbomble-plugins -- the plugins, one module and one jar each, built
          against the sbomble-spi of the same build. Not released with the two above.
```

The SPI, server and plugins are built together, and the plugins build against just the SPI.

#### Jars

| | |
|---|---|
| `server/target/sbomble.jar` | the executable jar, what you run |
| `sbomble-server-<version>.jar` | the same jar installed in `~/.m2` or published to GitHub Packages |
| `sbomble-spi-<version>.jar` | the interface, what a plugin compiles against |

## Loading an SBOM

It can be loaded in three ways:

- as an argument: `java -Dloader.path=ext -jar server/target/sbomble.jar my-sbom.json`,
- in `application.properties`: `sbomble.sbom=/path/to/my-sbom.json`,
- at runtime: `curl -X POST -F file=@my-sbom.json http://localhost:8080/sbom`, which replaces the document
  that is currently loaded. A document that cannot be parsed is rejected without touching the one that is
  loaded.

## Documentation

| file | what it covers |
| --- | --- |
| [docs/api.md](docs/api.md) | the server's HTTP API: its endpoints, its two states, and what it serves about the SBOM that is loaded |
| [docs/client.md](docs/client.md) | the web client |
| [docs/plugins.md](docs/plugins.md) | the plugin interface: data providers, analyses, and building a plugin |
| [docs/design.md](docs/design.md) | the design: the domain model, parsing, indexing, logging, the tests, and what is not done yet |
| [plugins/README.md](plugins/README.md) | the plugins in this repository, the data they bundle, and building and running them |

## License

sbomble is licensed under the Apache License, Version 2.0: see LICENSE. NOTICE lists the third-party
work it includes, and the data the plugins bundle, with their licenses.
