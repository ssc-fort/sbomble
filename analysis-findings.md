## Objective

An analysis returns its findings as data rather than as a markdown report. The markdown report is
still served, but the SPI renders it from the findings, so an analysis no longer writes the tables.


## SPI

`io.sbomble.spi.Finding` is a record, and `io.sbomble.spi.Severity` an enum with the constants
`INFO`, `WARN` and `ERROR`.

```java
public record Finding (
	List<String> nodes,
	String kind,
	String description,
	Map<String,Object> values,
	List<String> context,
	Severity severity
) {}
```

- `nodes` are the ids of the things the finding is about, as the API addresses them: a component, a
  licence or a vulnerability, which are the nodes the figure draws. The id of the SBOM if the
  finding is about the document, one for a finding about a single node, two for one about a pair,
  e.g. a licence of one component conflicting with a licence of another
- `kind` is a short stable string naming what sort of finding this is, e.g. `gpl-licence` or
  `versions-behind`. Findings of one kind can be counted, filtered and grouped, which a description
  does not allow. The analysis chooses its own kinds
- `description` is what was found, in one sentence of plain text
- `values` is what was measured, if anything, e.g. `{"behind": 3, "unit": "major"}`. An analysis
  that reports an effort or a score puts the numbers here rather than writing them into the
  description. A value is a string, a boolean or a number, since it is a cell of a table. Findings
  of one kind should carry the same keys, and no key is one of the fixed column names. Empty if
  nothing was measured
- `context` is a path of node ids in the domain model. The path starts at the root component and
  follows dependencies to the node the finding is about, e.g. `[root, a, b]` for a finding about `b`,
  a dependency of `a`. The server does not read it. Empty for a finding about the document
- `severity` is how much it matters, as the analysis judges. The server does not check it or act on
  it. 

An analysis returns an `io.sbomble.spi.Result`, which is the findings and a sentence about the run
as a whole.

```java
public record Result (String summary, List<Finding> findings) {}
```

- `summary` is what the analysis wants said before the findings, e.g. "41 components checked, 12
  flagged". Null if it has nothing to say
- `findings` are the findings, in the order the analysis wants them read. Empty if it found nothing

Both records check what they are given, as the SPI's other records do -- `io.sbomble.spi.Document`
requires each field and copies what it holds, `io.sbomble.spi.Version` rejects a negative. Every
field but `summary` and `severity` is required non-null, a `kind` is not blank, and the collections
are copied, so a renderer and the json never meet a null or a list that changes under them.

`io.sbomble.spi.Analysis` changes: an analysis implements `analyse`, and `getAnalysisReport`
becomes a default method that renders the result. The analyses written against the old interface --
the example plugin's and the server's test one -- are deleted and written again as findings.

```java
interface io.sbomble.spi.Analysis extends io.sbomble.spi.Service {
	// unchanged: a stringified form schema in https://json-schema.org/
	public String getFormSchema();

	// the result of this analysis over the loaded SBOM, the map encodes a form as before
	public Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException;

	// a result as the summary and the tables described below
	default public String report(Result result) { ... }

	// the report in markdown. An analysis overrides this to put its own markdown before and after
	// the tables, calling report for the tables themselves
	default public String getAnalysisReport(Sbom sbom, Map<String,Object> form)
			throws ServiceUnavailableException {
		return report(analyse(sbom, form));
	}
}
```


## The report

The default rendering is the summary as a paragraph, written as the analysis gave it, then a table
per kind, each row a finding, in the order the analysis returned them. A result with no summary and
no findings renders empty.

```markdown
41 components checked, 12 flagged

## versions behind

| nodes | description | behind | unit |
| --- | --- | --- | --- |
| `pkg:pypi/flask@1.1` | two majors behind the latest release | 2 | major |
| `pkg:pypi/jinja2@2.11` | one major behind the latest release | 1 | major |

## licence conflict

| severity | nodes | description |
| --- | --- | --- |
| `ERROR` | `pkg:pypi/app@1.0`, `pkg:pypi/zlib@1.2` | GPL-3.0 under an MIT component |
```

The rules:

- a table per kind, kinds in the order they first appear, each under the kind as an `##` heading
  (written as lowercase words, like a value column below),
  and a table is a GitHub flavoured markdown one, header row and delimiter row as the example
- the fixed columns first -- severity, nodes, description -- then a column per key used in that
  kind's values, then context. The value columns are in the order the findings of that kind first
  use them, so a key a later finding introduces is appended, and a finding that does not carry a
  key leaves that cell empty
- a value column is headed by its key written as lowercase words: `spdxListed` is headed "spdx
  listed", `last_release` "last release". The json keeps the keys as they are
- a column is left out when no row of that kind fills it: no severity column on a table of
  measurements, no nodes column when no finding names a node, no context column when
  nothing named a place. Description is the exception and stays
- a node id, a context and a severity are written in backticks, and nodes and context join with a
  comma and a space inside their cell
- a cell is written as the analysis wrote it, numbers unformatted, except that a `|` becomes `\|`, a
  newline or a run of whitespace becomes one space, and the ends are trimmed, as a renderer trims
  them anyway. A kind is written as given, and a column's heading is written as a cell is

An analysis that wants prose or a mermaid figure adds markdown around the tables, keeping its own
headings at `#` so they sit above the kinds.


## APIs

1. `GET analysis/<analysis-id>/form` is unchanged
2. `GET analysis/<analysis-id>/md?form=<URL-encoded-form>` returns the report as markdown
3. `GET analysis/<analysis-id>/json?form=<URL-encoded-form>` returns the result as a JSON object:
   the analysis it ran, the document it ran over, the form it ran with, and the result's summary and
   findings. The analysis and the document are described as the other APIs describe them -- an id
   and a stringified version as `analyses` reports them, an id and a source as the SBOM API does,
   and the hashes as `hash` returns them, keyed by algorithm. The source is where the document came
   from and the hashes are what identify it. A finding is written as the fields of the record, in
   the order it declares them, every field including a null one, so each finding carries the same
   keys; a severity is its name

   ```json
   {
     "analysis": { "id": "ExampleAnalysis", "version": "1.0.0" },
     "sbom": { "id": "...", "source": "daleq.json", "hash": { "sha256": "8f4c..." } },
     "form": { "includeTests": false },
     "summary": "41 components checked, 12 flagged",
     "findings": [
       { "nodes": ["pkg:pypi/flask@1.1"], "kind": "versions-behind",
         "description": "two majors behind the latest release",
         "values": { "behind": 2, "unit": "major" }, "context": [], "severity": null }
     ]
   }
   ```
4. `GET analyses` is unchanged


The format is indicated by a path segment (`/md` and `/json`) and not a content type the client negotiates. A request with no document loaded, or a form that does not parse, is refused the
same way, and an analysis that fails -- an exception, or a null `Result`, which is a broken
plugin -- has the same result.


## The UI

The analysis moves out of the popup into a panel below the figure, holding the picker, the form,
the Run button and the report. The panel is collapsed until an analysis is run, so a page that is
only being read keeps the full height for the figure. The panel renders the markdown the report is
written in, and a mermaid fence in it is drawn as a figure, so an analysis that writes one is seen.

Clicking a node of a finding selects that node in the figure, highlights it and scrolls it into
view. A finding about a pair has two such nodes in its cell, each one clickable. The figure carries
the id of what a node stands for as `data-id`, a component, a licence or a vulnerability alike, so
a node is found by that. A node the figure draws more than once, which a duplicated component is,
selects the first of them, and a node the figure does not hold at all -- a test dependency the
client left out -- is written as text rather than a link.
