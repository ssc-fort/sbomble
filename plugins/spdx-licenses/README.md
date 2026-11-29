## sbomble plugin for spdx license data

### About 

This plugin provides license details sourced from https://github.com/spdx/license-list-data . 

### Acquiring and Updating License Metadata

The license data is distributed in `src/main/resources` , run `fetch-data.sh` to update it. 

### Building and Installing the Plugin 
- the plugin is a module of the sbomble build: `mvn package` at the root of _sbomble_ builds it with
  the rest, or `mvn -pl plugins/spdx-licenses -am package` builds only it and the _sbomble spi_ it needs
- copy the built plugin `plugins/spdx-licenses/target/sbomble-spdx-licenses-<version>.jar` into sbomble's
  `ext/` folder to install the plugin

### Common issues

The plugin is built against the _sbomble spi_ of the same build, so its version is always the server's.
A jar from another build of _sbomble_ may not load.

### Data Model

There are two notable design decisions: 

1. The following properties are removed as they are redundant with `licenseText`:
   - `standardLicenseHeaderHtml`
   - `licenseTextHtml`
   - `standardLicenseHeader`
   - `standardLicenseTemplate`
   - `standardLicenseHeaderTemplate`
2. If a license is ambiguous, the details for a list of matches is displayed. In particular, this is the case if licenses lack versioning information, and multiple versions are available in the database. 