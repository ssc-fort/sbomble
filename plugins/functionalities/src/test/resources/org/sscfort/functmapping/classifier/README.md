# Published package test fixtures

These are the original, unmodified registry distributions, checked into test resources so classification tests run offline. They are analysed as data: tests do not install packages, import Python/JavaScript modules, load package classes, or execute their code. All input versions are fixed; tests never download packages or resolve a floating version. Total archive size: 739,535 bytes.

| Backend | Artifact | Bytes | License |
| --- | --- | ---: | --- |
| jvm | `commons-lang3-3.18.0.jar` | 702952 | Apache-2.0 |
| py | `backoff-2.2.1-py3-none-any.whl` | 15148 | MIT |
| py | `backoff-2.2.1.tar.gz` | 17001 | MIT |
| npm | `fs.realpath-1.0.0.tgz` | 4434 | ISC and MIT |

`SHA256SUMS` pins each artifact and is verified when tests copy a fixture into a temporary directory. `provenance.json` records the original URLs, sizes, checksum pins, licenses, and acquisition verification. Original license and notice files remain inside the archives and are also available beside them. Retrieved 2026-11-23.

- `jvm/commons-lang3-3.18.0.jar`: [upstream artifact](https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/3.18.0/commons-lang3-3.18.0.jar). Verified against Maven Central SHA-1 (SHA-256 pinned locally). SHA-256: `4eeeae8d20c078abb64b015ec158add383ac581571cddc45c68f0c9ae0230720`.

- `py/backoff-2.2.1-py3-none-any.whl`: [upstream artifact](https://files.pythonhosted.org/packages/df/73/b6e24bd22e6720ca8ee9a85a0c4a2971af8497d8f3193fa05390cbd46e09/backoff-2.2.1-py3-none-any.whl). Verified against PyPI release metadata SHA-256. SHA-256: `63579f9a0628e06278f7e47b7d7d5b6ce20dc65c5e96a6f3ca99a6adca0396e8`.

- `py/backoff-2.2.1.tar.gz`: [upstream artifact](https://files.pythonhosted.org/packages/47/d7/5bbeb12c44d7c4f2fb5b56abce497eb5ed9f34d85701de869acedd602619/backoff-2.2.1.tar.gz). Verified against PyPI release metadata SHA-256. SHA-256: `03f829f5bb1923180821643f8753b0502c3b682293992485b0eef2807afa5cba`.

- `npm/fs.realpath-1.0.0.tgz`: [upstream artifact](https://registry.npmjs.org/fs.realpath/-/fs.realpath-1.0.0.tgz). Verified against npm release metadata SHA512. SHA-256: `9e80cb8713125aa53df81a29626f7b81f26a9be1cd41840b3ccdcae4d52e8f9c`.

## Semantic regression coverage

- Commons Lang: Java object-stream serialization in `SerializationUtils`, reflective method invocation, and the `Thread::sleep` invokedynamic method reference in `ThreadUtils`. Serialization must remain separate from general structured-data processing.
- backoff, in both wheel and source-distribution layouts: synchronous `time.sleep`, asynchronous `asyncio.sleep`, and logging through `logging.getLogger`.
- fs.realpath: filesystem metadata and symlink lookup through `fs.lstatSync` and `fs.readlink`; no filesystem-write findings.
- The top-level router must return exactly the same findings as the appropriate backend for every artifact.

Assertions select known API callsites and relevant boundaries rather than freezing every finding or relying on a whole-package category count. Small generated source/bytecode fixtures remain for edge cases such as shadowing, malformed archives, lambda bodies, file modes, and multi-release selection.
