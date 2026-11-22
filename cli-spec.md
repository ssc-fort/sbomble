I want to design a command line client for sbomble.

## Objective

The objective of the CLI is to serve these users of sbomble, outside the UI:

1. developer: checks the SBOM of their own project before a release
2. CI pipeline: fails a build when an analysis of its SBOM reports a finding the project does not accept
3. reviewer: triages a third-party SBOM
4. researcher: runs studies over many SBOMs, loading them one at a time
5. supply chain risk manager: tracks components across many products over time, not served until the server can hold many SBOMs (open question 1)

The CLI is written in Go, and talks to a running sbomble server over its HTTP API.
It does not run sbomble in-process.
The CLI needs a running server. In CI, the job starts one, then runs the CLI against `localhost`.


## Interfaces

The CLI has two interfaces. Each is shaped around something different:

| interface | shaped around | example |
|-----------|---------------|---------|
| API-shaped | the endpoints of the HTTP API | `sbomble api <path>` |
| task-oriented | a user's goal | `sbomble check` for CI |

1. API-shaped: `sbomble api <path>` sends a request to any endpoint, and prints the response. It gives access to all of sbomble's functionality.
2. task-oriented: commands that do a whole job for one kind of user, with output for people

The API has few resources, and each has one or two endpoints, so there are no commands per resource, as `sbomble <object> <verb>`.
They can be added if the API grows.

The commands are built with [cobra](https://github.com/spf13/cobra), as `gh` and `kubectl` are.

Every command uses the same exit codes:

| code | meaning |
|------|---------|
| `0` | success: a 2xx response, or the policy passed |
| `1` | the policy failed (`check` only) |
| `2` | a usage error: a bad flag or argument |
| `3` | the server could not be reached |
| `4` | the server returned an HTTP error |


## The API-Shaped Interface

```
sbomble api <path> [flags]
```

The path is relative to the server, and is sent as given. A purl goes in the path unescaped, as the server expects.

| flag | meaning |
|------|---------|
| `-X, --method` | the HTTP method, `GET` by default, `POST` when `--input` or `--form` is given |
| `--input <file>` | the request body from a file, `-` for stdin |
| `--form field=@path` | a multipart field, `POST /sbom` takes its uploads as `file` |
| `--query key=value` | a query parameter, such as `form` for an analysis |
| `-H, --header` | an extra header |
| `--jq <expr>` | filter JSON output |
| `-i, --include` | print the status and headers |
| `--server <url>` | the server |

The server is resolved in this order: `--server`, `SBOMBLE_SERVER`, the config file, `http://localhost:8080`.

The response is written to stdout: JSON, markdown or text, depending on the endpoint.
When stdout is a terminal, JSON is indented and coloured. When it is piped, JSON is written as it comes.

```
sbomble api sbom --form file=@daleq.json
sbomble api analyses --jq '.[].id'
sbomble api components/pkg:maven/com.google.code.gson/gson@2.13.2
sbomble api analysis/license-audit/md > report.md
sbomble api sbom -X DELETE
```


## The Task-Oriented Interface

A task command does a whole job, and may call several endpoints.

```
sbomble check bom.json
```

This serves the CI pipeline and the developer.
It loads the SBOM, runs the analyses the project file names, applies the policy, prints a report and exits with `0` for pass and `1` for fail.

```
sbomble report bom.json > report.md
```

This serves the reviewer.
It loads the SBOM, runs the analyses the project file names and writes one markdown report ([#23](https://github.com/ssc-fort/sbomble/issues/23)).

Both read the project file, `.sbomble.yml`, from the current directory. `--config <file>` names another.

The researcher uses `sbomble api` with `--jq`, in scripts.

The details are to be designed.


## The Project File

The project file is `.sbomble.yml`, at the project's root.
It says which analyses run, with their inputs, and holds the policy.
`check` and `report` both read the analyses. Only `check` applies the policy.

```yaml
analyses:                   # the analyses to run, each with its inputs
  license-audit:
    includeTests: false
    unknownIsAnError: true
  project-health: {}        # the defaults
fail-on: ERROR              # findings at or above this severity fail the build
override:                   # the project's own severity for a kind
  license-audit:
    copyleft: ERROR
    uncategorised: ignore
waive:                      # accepted findings
  - analysis: license-audit
    kind: copyleft
    node: GPL-2.0-only
    reason: used only in tests
    expires: 2027-03-01
```

Without a file, every installed analysis runs with its defaults, and `check` fails on `ERROR`.
`--fail-on` on the command line overrides the file.

### Analyses

`analyses` maps an analysis id to its inputs.
The inputs are the form of the analysis, the values its form schema (`GET /analysis/{id}/form`) defines.
An input the file leaves out takes the default the schema gives.
Without `analyses`, every installed analysis runs with its defaults.

### The policy

A CI build should fail when an analysis reports a finding the project does not accept. A finding has a `kind`, a `severity` (`INFO`, `WARN` or `ERROR`, or none for a measurement), a `description`, the `nodes` it is about, `values` and a `context`.
The severity is set by the analysis plugin.
A policy says which findings fail the build: `fail-on`, `override` and `waive`. A waiver is a finding the project has accepted.

### Waivers

A waiver matches a finding by its analysis id, its `kind` and a node, such as a purl or a licence id.
Each waiver has a reason and an expiry date. An expired waiver no longer applies.

### Later

Rules that combine conditions, such as copyleft allowed only in test dependencies, could be written in [CEL](https://github.com/google/cel-spec).
CEL has a Go and a Java implementation, so such rules could also run in the server.

### To be resolved

1. a file that names an analysis that is not installed either fails or skips it


## Open Questions

1. the server holds one SBOM at a time: builds that share a server overwrite each other's SBOM, and the supply chain risk manager needs many SBOMs
2. the server has no authentication
3. which users come first
