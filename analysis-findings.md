## Objective

An analysis returns its findings as data rather than as a markdown report. The markdown report is
still served, but the server renders it from the findings, so an analysis no longer writes one.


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

- `nodes` are the ids of the components the finding is about. Empty if it is about the document,
  one for a finding about a component, two for one about a pair of them, e.g. a licence of one
  conflicting with a licence of the other
- `kind` is a short stable string naming what sort of finding this is, e.g. `gpl-licence` or
  `versions-behind`. Findings of one kind can be counted, filtered and grouped, which a description
  does not allow. The analysis chooses its own kinds
- `description` is what was found, in one sentence of plain text
- `values` is what was measured, if anything, e.g. `{"behind": 3, "unit": "major"}`. An analysis
  that reports an effort or a score puts the numbers here rather than writing them into the
  description. Findings of one kind should carry the same keys. Empty if nothing was measured
- `context` are the places the finding sits, as strings the analysis chooses: a json pointer into
  the document, a path through the dependency graph, or anything else it can name. The server does
  not read them. Empty if the analysis names no place
- `severity` is how much it matters, as the analysis judges. The server does not check it or act on
  it. Null for a measurement, which is not a problem

An analysis returns a `io.sbomble.spi.Result`, which is the findings and a sentence about the run
as a whole.

```java
public record Result (String summary, List<Finding> findings) {}
```

- `summary` is what the analysis wants said before the findings, e.g. "41 components checked, 12
  flagged". Null if it has nothing to say
- `findings` are the findings, in the order the analysis wants them read. Empty if it found nothing

`io.sbomble.spi.Analysis` changes: an analysis implements `analyse`, and `getAnalysisReport`
becomes a default method that renders the result.

```java
interface io.sbomble.spi.Analysis extends io.sbomble.spi.Service {
	// unchanged: a stringified form schema in https://json-schema.org/
	public String getFormSchema();

	// the result of this analysis over the loaded SBOM, the map encodes a form as before
	public Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException;

	// the report in markdown, by default the summary and the tables described below. An analysis
	// overrides this to put its own markdown before and after them
	default public String getAnalysisReport(Sbom sbom, Map<String,Object> form);
}
```


## The report

The default rendering is the summary as a paragraph, then a table per kind, each row a finding, in
the order the analysis returned them.

```markdown
41 components checked, 12 flagged.

## versions-behind

| nodes | description | behind | unit |
| --- | --- | --- | --- |
| `pkg:pypi/flask@1.1` | two majors behind the latest release | 2 | major |
| `pkg:pypi/jinja2@2.11` | one major behind the latest release | 1 | major |

## licence-conflict

| severity | nodes | description |
| --- | --- | --- |
| `ERROR` | `pkg:pypi/app@1.0`, `pkg:pypi/zlib@1.2` | GPL-3.0 under an MIT component |
```

The rules:

- a table per kind, kinds in the order they first appear
- the fixed columns first -- severity, nodes, description -- then a column per key used in that
  kind's values, then context
- a column is left out when no row of that kind uses it: no severity column on a table of
  measurements, no context column when nothing named a place
- nodes and context join with a comma inside their cell
- values are written as they come, numbers unformatted

An analysis that wants prose or a mermaid figure adds markdown around the tables.


## APIs

1. `GET analysis/<analysis-id>/form` is unchanged
2. `GET analysis/<analysis-id>/md?form=<URL-encoded-form>` returns the report as markdown
3. `GET analysis/<analysis-id>/json?form=<URL-encoded-form>` returns the result as a JSON object:
   the analysis id, its version, the source of the document it ran over, the form it ran with, the
   summary, and the findings as an array of objects with the fields of the record. The server fills
   in everything the analysis did not
4. `GET analyses` is unchanged

The format is a path segment and not a content type the client negotiates.


## The UI

The analysis moves out of the popup into a panel below the figure, holding the picker, the form,
the Run button and the report. The panel is collapsed until an analysis is run, so a page that is
only being read keeps the full height for the figure.

Clicking a node of a finding selects that component in the figure, highlights it and scrolls it
into view. A finding about a pair has two such nodes in its cell, each one clickable.
