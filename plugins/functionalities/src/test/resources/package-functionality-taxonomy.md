# Software Package Functionality Taxonomy and Literature Review

Prepared: 6 November 2026

Taxonomy refined: 9 November 2026 — separate object/message serialization from structured-data format processing.

Taxonomy clarified: 11 November 2026 — define serialization by capability, with open-ended examples and explicit treatment of RMI marshalling.

Taxonomy refined: 11 November 2026 — split filesystem access into read and write capabilities for security-oriented analysis.

Taxonomy clarified: 13 November 2026 — distinguish supplied development tooling from incidental build infrastructure and dependency-only metadata; permit explicit zero-label review outcomes.

## Proposed initial taxonomy

Start with **27 coarse, multi-label categories**, with optional sublabels for later refinement. A package can be labelled `logging-observability`, `filesystem-write`, and `network-client` together.

The key design choice is to distinguish **functionality the package provides** from **capabilities it uses internally**. A logging library may provide logging while using file access, networking, or reflection. Recording that distinction will make the labels much more useful.

The taxonomy below is a proposed synthesis; it is not an established academic standard.

Category membership is determined by functionality. Named libraries, formats, protocols, and APIs are illustrative, non-exhaustive examples, not an allowlist. Unlisted and custom implementations qualify when code evidence satisfies the category definition.

| Label | Included functionality and suggested boundaries |
|---|---|
| `network-client` | Outbound connections: HTTP clients, sockets, DNS, email, remote-service SDKs, downloads. |
| `network-server` | Listening for connections, HTTP servers, routing, request handling, RPC servers, proxies. |
| `messaging-ipc` | Communication between processes or services, including message brokers, publish/subscribe, event buses, distributed queues, and remote method/procedure invocation. |
| `filesystem-read` | Reading file contents or observing filesystem state: metadata/permission/existence queries, directory listing or traversal, and file/directory watching. Evidence must identify whether the capability reads contents or only observes metadata, names, or events. |
| `filesystem-write` | Mutating filesystem contents or state: creating, writing, appending, truncating, or deleting files/directories; renaming/moving entries; creating links; changing permissions, ownership, or timestamps. Mutation qualifies even when no file contents are written. |
| `persistence-caching` | Database access, ORM, transactions, object storage, persistent key-value stores, caching. |
| `structured-data` | Parsing, formatting, schema validation, and format-oriented data mapping for JSON, XML, YAML, CSV, and similar general structured-data formats. JSON/XML/YAML output APIs remain here even when named “serialize” or “dump”. |
| `serialization` | Encoding in-memory objects, object graphs, or typed messages into an external representation, and/or reconstructing them from that representation, for storage or communication. Includes object-state codecs and argument/result marshalling or unmarshalling, whether built into a runtime, provided by a library, generated, or implemented by custom code. Apply the `structured-data` boundary above for general-format processing. |
| `text-processing` | String transformations, regular expressions, searching, tokenization, text comparison, character encoding. |
| `binary-archives` | Binary formats, byte buffers, binary encoding, compression, archive creation and extraction. |
| `cryptography` | Encryption, cryptographic hashing, signatures, key generation and management, certificate operations. |
| `identity-access` | Authentication, authorization, sessions, OAuth/OIDC, credential verification, access-control policies. |
| `configuration-secrets` | Configuration loading, environment settings, feature flags, secret retrieval and management. |
| `logging-observability` | Logging, metrics, tracing, profiling, diagnostics, error reporting, health monitoring. |
| `process-os` | Process creation, shell commands, signals, OS inspection, environment manipulation, system administration. |
| `concurrency-scheduling` | Threads, asynchronous execution, synchronization, executors, timers, scheduling, in-process task queues. |
| `reflection-dynamic-loading` | Runtime introspection, reflective access or invocation, dynamic imports, class loading, runtime discovery. |
| `code-generation-execution` | Source or bytecode generation, compilation, interpretation, scripting, expression evaluation, `eval`-style execution. |
| `native-hardware` | Foreign-function interfaces, native-library loading, direct memory access, devices, hardware interfaces. |
| `collections-algorithms` | Collections, iterators, general-purpose data structures, sorting, graph algorithms, functional utilities. |
| `time-localization` | Dates, durations, calendars, time zones, locale-aware formatting, translations and localization. |
| `numerical-data-ml` | Numerical computation, statistics, tabular analysis, scientific computing, machine learning and inference. |
| `ui-rendering-templates` | Browser, desktop, and terminal interfaces; DOM manipulation; component rendering; template expansion. |
| `media-documents` | Images, audio, video, PDF and office documents, fonts, graphics, document conversion. |
| `testing-verification` | Test frameworks, assertions, mocking, property-based testing, fuzzing, coverage, test-data generation. |
| `build-development` | Tools and reusable tool configurations supplied to consumers for building, bundling, packaging, dependency resolution/analysis, linting, formatting, source analysis, or documentation generation. Relevant shipped scripts, plugin descriptors, and presets can establish the role. A project’s own build/CI/release files, BOM version constraints, ordinary dependency declarations, and empty relocation/aggregation artifacts do not by themselves qualify. |
| `application-composition` | Dependency injection, component wiring, plugin frameworks, application lifecycle, workflow orchestration. |

Some deliberate overlaps are useful. A remote database client can receive both `persistence-caching` and `network-client`; a template engine can receive `ui-rendering-templates` and, where applicable, `code-generation-execution`.

For a first release, keep scientific computing and ML together, and use sublabels such as `machine-learning`, `statistics`, and `numerical-computing`. Split a category once the annotated corpus shows that the distinction matters.

## Consistent label assignment

1. **Record the relationship to each label.** Use `provides` for functionality exposed to consumers and `uses-internally` for implementation behavior. A package can have both relationships.
2. **Keep direct and dependency-derived evidence separate.** A dependency on an HTTP library suggests networking, but does not establish that a particular package entry point uses it. Preserve the dependency path and, where available, call evidence.
3. **Classify package versions and relevant artifacts.** Browser and Node.js builds, optional extras, and platform-specific distributions may have different capabilities.
4. **Record execution phase.** Installation, import/initialization, normal runtime, and development/test behavior are materially different.
5. **Retain evidence and uncertainty.** Store documentation passages, API symbols, code locations, or observed calls alongside each assignment. “Unknown” should remain distinct from “absent.”
6. **Separate format processing from object/message serialization.** Use `serialization` whenever the object/message encoding or reconstruction capability defined above is evidenced, including unlisted and custom implementations. Keep JSON/XML/YAML/CSV parsing, emitting, validation, and format-oriented data mapping in `structured-data`; the word “serialize” in an API name alone does not decide the label. Assign both only when separately evidenced features support both categories. A binary representation alone does not justify `binary-archives`, and serialization alone does not establish filesystem access, reflection, or code execution.
7. **Assign filesystem directions independently.** Use `filesystem-read` and/or `filesystem-write` according to the supported operations, with separate output records and direction-specific evidence. Copying a file typically supports both; renaming or deleting one establishes write capability without automatically establishing content-read capability. Read/write modes such as `r+`, `w+`, or `a+` support both directions when evidenced. For a mode selected dynamically, inspect the supported paths rather than assuming both. Pure path-string manipulation and generic in-memory streams qualify for neither. Record metadata/list/watch-only access explicitly; a read label does not always imply access to file contents. The former `filesystem` category is retired.

8. **Distinguish product functionality from project infrastructure.** Source format does not decide a category: a declarative script or descriptor can establish a supplied Maven plugin/build-tool preset, while the same kind of file used only to build or publish an application library does not establish `build-development`. Keep dependency/publication metadata separate from implementation and do not propagate dependency capabilities automatically. Inspect artifact contents and explicitly identify reviewed platform/multiplatform variants.
9. **Permit zero supported labels.** Record metadata-only artifacts and insufficient evidence as separate unclassified review reasons outside this taxonomy. Preserve their identity, rationale, and evidence in the batch manifest and unclassified report, without inventing a functional category or forcing a positive assignment. An artifact with real implementation can receive supported labels even if it is named a starter or uses POM packaging.

For example, an in-memory JSON parser would provide `structured-data`. A file-loading API would add `filesystem-read`; a file-saving API would add `filesystem-write`. A package exposing both receives both labels. Reflection used by its object mapper would support `reflection-dynamic-loading` as an internal capability.

Illustrative examples of `serialization` include Commons Lang's `SerializationUtils`, Python pickle, Java object streams, Protobuf message codecs, and [Kryo's object-graph serialization](https://github.com/EsotericSoftware/kryo). These examples are non-exhaustive. Protobuf wire encoding/decoding is no longer classified as `structured-data`. A package with an additional JSON parsing feature may receive both, with separate code evidence for each.

**RMI and RPC:** argument/result marshalling and unmarshalling qualify as `serialization`, including when delegated to a runtime or codec. For example, Java RMI uses Java object serialization to pass non-remote object arguments and results by copy; remote objects are represented by remote references. [Java RMI parameter-passing specification](https://docs.oracle.com/en/java/javase/26/docs/specs/rmi/objmodel.html)

Classify the remote-invocation functionality itself under `messaging-ipc`, with `network-client` and/or `network-server` according to the evidenced role. Record the serialization mechanism separately, usually as internal or delegated use in an RMI/RPC implementation. A package name, dependency declaration, or remote-interface declaration alone does not establish a marshalling code path.

For example, Python `json.dumps` remains `structured-data`, while `pickle.dumps` is `serialization`. The demonstrated format and feature determine the category; the shared method name does not.

Reserve an **unclassified status**, outside the functional taxonomy, with separate `metadata-only` and `insufficient-evidence` reasons. The former describes the reviewed artifact’s metadata/marker role; the latter records uncertainty about implementation functionality. Neither means that dependent packages lack capabilities. In both cases an empty functional-label set is valid, and no positive output record should be fabricated.

A BOM such as `com.alibaba.cloud:spring-cloud-alibaba-dependencies` specifies dependency versions; it does not supply a dependency resolver or build-plugin implementation. This interpretation follows the distinction between [Maven BOM imports](https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html#Bill_of_Materials_.28BOM.29_POMs) and [Maven plugin goals](https://maven.apache.org/guides/plugin/guide-java-plugin-development.html). A meaningful descriptor or script shipped as part of a build-tool product remains acceptable evidence. This is a clarification of this taxonomy’s annotation policy, not a new academic result.

## Short literature review

The following literature covers functional categorization, cross-ecosystem annotation, and analysis of implementation capabilities.

### 1. MUDABlue: multi-label software categorization

**Kawaguchi, Garg, Matsushita and Inoue (2004), *MUDABlue: An Automatic Categorization System for Open Source Repositories*, APSEC.**

MUDABlue uses latent semantic analysis of source-code identifiers to discover categories and permits a system to belong to multiple categories. It provides an early foundation for treating software as having several functional aspects. Its automatically discovered categories serve repository exploration; this tool would additionally need stable, human-readable definitions suitable for consistent annotation. [Paper](https://sdlab.naist.jp/project/muda-blue/506.pdf)

### 2. CLAN: API usage as evidence of functionality

**McMillan, Grechanik and Poshyvanyk (2012), *Detecting Similar Software Applications*, ICSE.**

CLAN identifies related Java applications using API usage and semantic relationships between API classes and packages. Its evaluation found higher precision than MUDABlue for the studied similarity task. This supports using API calls as evidence alongside package descriptions. Its limitation for this setting is that Java-specific API relationships require adaptation to other ecosystems; application similarity also differs from assigning explicit functionality labels. [Paper](https://www.cs.wm.edu/~denys/pubs/ICSE12-CLAN.pdf)

### 3. Automated classification of Maven libraries

**Auch, Balluff, Mandl and Wolff (2024), *Towards an Automated Classification of Software Libraries*, SN Computer Science.**

This study directly addresses Maven library classification using artifact identifiers and tags. On 28,600 labelled entries, it reports balanced accuracy of 71.36% using identifiers, 92% using tags, and 94.12% with its hybrid approach. It supports metadata-based classification as an initial baseline. Those results concern its particular classes and dataset, however, and do not establish equivalent accuracy for internal capabilities such as reflection or filesystem access. [Article](https://link.springer.com/article/10.1007/s42979-024-02654-2)

### 4. Cross-ecosystem functional categorization

**Paramitha, Feng, Massacci and Budde (2024), *Cross-ecosystem categorization: A manual-curation protocol for the categorization of Java Maven libraries along Python PyPI Topics*, preprint.**

This is the closest match to the cross-ecosystem objective: a human-guided, language-independent categorization protocol demonstrated on 256 Maven libraries. Related work by **Feng, Paramitha, Budde and Massacci, *A methodology to perform cross-ecosystems case-control security studies: Java/Maven vs Python/PyPI*, published online in 2026** (assigned to the 2027 volume of *Empirical Software Engineering*), describes 24 PyPI-derived categories, supporting descriptions, and a multi-assessor process. These are useful starting points for annotation guidelines. Their emphasis is a library’s main functional purpose; capability labels would supplement that approach. The papers are related work from the same research group. [2024 preprint](https://arxiv.org/abs/2403.06300), [2026 journal article](https://link.springer.com/article/10.1007/s10664-026-10873-9)

### 5. Package-level capability permissions

**Ferreira, Jia, Sunshine and Kästner (2021), *Containing Malicious Package Updates in npm with a Lightweight Permission System*, ICSE.**

This work studies package-level permissions and implements four coarse permissions: network, filesystem, process, and an encompassing permission for metaprogramming constructs. It strongly motivates tracking low-level capabilities separately from advertised package purpose. Its categories support runtime restriction, so they are much coarser than the functional labels needed for discovery and comparison. [Paper](https://www.andrew.cmu.edu/user/liminjia/research/papers/npm-permissions-icse21.pdf)

### 6. Combining metadata, static analysis, and observed behavior

**Zhou et al. (2024), *A Large-scale Fine-grained Analysis of Packages in Open-Source Software Ecosystems*, preprint.**

This study examines package metadata, static function evidence, and dynamically observed behavior, including file, network, and process operations. It offers a useful model for combining several evidence sources. Its empirical ecosystems are npm, PyPI, and RubyGems, and its dynamic analysis focuses on installation behavior; it does not validate Maven coverage or comprehensive runtime functionality classification. [Paper](https://arxiv.org/html/2404.11467v1)

## Recommended starting approach

This reading of the literature supports a tool with **a stable multi-label vocabulary, metadata-based suggestions, and code/API evidence for implementation capabilities**.

For validation, manually annotate a balanced sample from all three ecosystems, measure agreement separately for each label, and evaluate classification with package families kept together when splitting training and test data. This would reveal ambiguous boundaries before expanding the taxonomy.
