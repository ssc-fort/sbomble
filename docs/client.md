# The web client

The client is a single page served by the server at `/`. It is deliberately thin: the conversion of the
domain model into a mermaid figure happens on the server (`io.sbomble.MermaidGenerator`, tested by
`MermaidGeneratorTest`), the client fetches the result from `/mermaid` and renders it.

- **The figure.** A mermaid flowchart in a pan/zoom viewport: drag to pan, cmd/ctrl+scroll to zoom, and
  buttons for zoom in / out / fit / 100% on the bar of the figure itself -- that bar is the only place
  they are, the toolbar at the top does not repeat them. The figure is fitted to the width of the
  viewport when it is rendered. Mermaid's edge and text-size limits are lifted so large SBOMs render.
- **Search.** The search box highlights every node whose label contains the query with an orange
  background and reports the number of matches; Enter steps through them, Escape clears. It offers
  autocomplete from the labels in the current figure (component names and vulnerability ids, each once).
- **The menu.** A right click on any node opens a menu. *show details* fetches the node from the API it
  belongs to -- `/components/{purlOrCPE}`, `/vulnerabilities/{cveOrAdvisory}` or
  `/licenses/{licenseName}` -- and shows the answer in the popup. *open website* opens the page the node
  is described on in a new tab, and is only offered for a node that has one. A right click on a
  `<<copy N/M>>` node shows the details and the website of the component itself: every node of the figure
  carries the id the API addresses it by, and a copy carries the id of what it is a copy of.

  *show source* opens the SBOM document itself in a new tab -- `/source` with the lines the node was
  defined on -- and is only offered for a node the document locates. A component points at *every* entry
  the document has for it, so a component the document lists twice marks both of them and the defect is
  there to see; a license points at the place the component it hangs off declares it, and a vulnerability
  at its entry. The figure carries the lines as `data-loc`, so the menu does not have to ask for them, and
  a copy carries the lines of the component it is a copy of.

  *go to first copy* is offered on a `<<copy N/M>>` node with N greater than 1 -- a copy that is drawn as
  a leaf and says `dependencies omitted`. It brings the first copy of that component into the middle of
  the viewport and selects it, which is where its dependencies, its licenses and its vulnerabilities are.
  The copies of a component are found by the id the node carries rather than by its label, so two
  components that are written the same way are not confused for one another.
- **Selection.** Clicking a node outlines its neighbourhood in orange -- the node, its parent, its
  direct dependencies and its vulnerabilities, plus the edges connecting them. A vulnerability and a
  license are selected the same way, which outlines the node and the component it hangs off. Clicking a
  `<<copy N/M>>` node shows the neighbourhood of the first copy, the one that carries the expanded
  subtree. Clicking empty canvas, or pressing Enter in the search box, returns to search highlighting.
- **The summary.** Under the header, the client shows the one line summary from `/metadatasummary` --
  the format with a link to its specification, the creation time written for the reader's locale
  (`navigator.language`), and the tools that produced the document. The format and the tools are links,
  to the specification and to the home pages. The checksums from `/hash` follow, in a monospace font, so
  that the document being viewed can be quoted exactly. A `[details]` link at the end of it
  opens a popup with a two column table of everything the document says about itself, fetched from
  `/metadata`. Escape, the close button or a click on the backdrop closes the popup.

  The popup is generic: `showDataDialog(url, title)` fetches a JSON object from an endpoint and shows it
  as a key / value table under the given title, so the same popup serves any endpoint that answers with a
  map. `[details]` is `showDataDialog('metadata', 'SBOM metadata')`, and *show details* on a node calls it
  with that node's endpoint. A 404 means there is nothing to show and is not an error; nested values are
  flattened into dotted keys the way `/metadata` already is, so the details of a component read as a table.
  A value under a key whose last segment is `url` -- `url`, `externalReferences.1.url` -- is shown as a
  link that opens in a new tab, if the value really is a http(s) url: the key says the document meant a
  url there, and the value says it kept the promise, so `mailto:` addresses and `NOASSERTION` stay text.
  *open in new tab*
  closes the popup and shows the same title and table as a page of its own, which is what you want when
  the table is long or you want to keep it next to the figure.
- **Test dependencies.** *show test components* in the toolbar draws them or leaves them out. It is only
  offered for an SBOM that has any -- `/sbom` reports how many -- and it is checked to begin with, so
  nothing is hidden unless it is asked for. Unchecking it asks the server for `mermaid?tests=false` and
  redraws: the figure is built there, so what comes back is a figure of what the program ships, with the
  copy numbers, the edges and the size of that smaller graph rather than a pruned version of the big one.
- **Analyses.** *Analyse* in the toolbar opens a panel under the figure, and the window is then split:
  the figure keeps the top of it and the panel the bottom, each scrolling on its own, so that a finding
  and the node it names are in view at once. The divider between them drags. The panel offers the
  analyses from `/analyses`, builds its form from the json schema of the one that is picked, and renders
  the markdown `/md` answers with, including a mermaid fence as a figure of its own. Every node id in
  the report that the figure draws becomes a link that selects that node and brings it into the middle
  of the viewport; an id the figure does not hold -- a test dependency that was left out -- stays text.
  The panel is about the document that was loaded, so loading or reloading one closes it.
- **Upload.** *Upload SBOM* (or dropping a file anywhere on the page) posts the document to `/sbom`,
  which replaces the SBOM the server holds, and the figure is redrawn. *Reload* re-fetches the figure,
  which is useful when the SBOM was replaced by someone else.
- **Links.** No node in the figure is a link. A click means the same thing everywhere -- it selects the
  node -- and the page a node is described on is *open website* in the menu, for every kind of node
  alike. The figure carries no mermaid `click` directive at all, which is also what keeps mermaid from
  turning a node into a link with a tooltip that covers the menu.

  The client does not ask for the links: the figure already carries the url of every node that has one,
  found by the same `io.sbomble.LinkResolver` the `*link` endpoints use.

There is deliberately no details table -- component, vulnerability and license details are available from
the API and will be presented differently.

`server/src/main/resources/static/mermaid.min.js` is mermaid 11.17.2, the unmodified `dist/mermaid.min.js` from
the [mermaid npm package](https://www.npmjs.com/package/mermaid) (MIT). It is vendored so that the client
works without internet access.
