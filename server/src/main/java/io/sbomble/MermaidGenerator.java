/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.License;
import io.sbomble.model.Location;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Renders the domain model of an SBOM as a mermaid flowchart, using the conventions established in the
 * cdx-spike prototype.
 *
 * <p>The dependency graph is a DAG, the figure is a tree: a component reached through several parents is
 * <em>unfolded</em> into one node per usage context, each carrying the extra label line
 * <code>&lt;&lt;copy N/M&gt;&gt;</code>. The unit is an <em>entry</em> of the document rather than a
 * component, because a document may list one component several times and each listing states
 * dependencies and licenses of its own. An entry is expanded the first time the walk reaches it and is a
 * leaf every later time, saying <code>dependencies omitted</code> where it states dependencies, so each
 * subtree occurs once and cycles are broken.</p>
 *
 * <p>Styling: the root is white, runtime and compile time dependencies are light blue, test dependencies
 * -- the components the model flagged with {@link io.sbomble.model.Component#isTest()}, see
 * {@link io.sbomble.model.Scopes} -- are light grey. A component with an active vulnerability gets a
 * thick red border and a bold red font, one whose vulnerabilities are all assessed as not affecting the
 * application (VEX) the same in purple. Vulnerabilities are round nodes under the first copy of the
 * component they affect, drawn once however many times the document lists it. Licenses are round nodes
 * in light orange, drawn per listing, except a listing declaring the same set as one already drawn.
 * </p>
 *
 * <p>Every node carries the page it is described on where {@link LinkResolver} finds one, but no node
 * opens it on a click: a click selects a node in the client, whatever kind it is, and the page is offered
 * by the menu a right click opens.</p>
 *
 * @author jens dietrich
 */
public class MermaidGenerator {

    /** The logger used by the mermaid rendering module. */
    public static final Logger LOGGER = LoggerFactory.getLogger(MermaidGenerator.class);

    private static final String LIGHT_BLUE = "#ADD8E6";
    private static final String LIGHT_ORANGE = "#FFE0B2";
    private static final String LIGHT_GREY = "#D3D3D3";
    private static final String WHITE = "#FFFFFF";
    private static final String BLACK = "#000000";
    private static final String RED = "#D00000";
    private static final String PURPLE = "#8000C0";
    private static final String DARK_BLUE = "#00008B";

    /**
     * The icons the labels carry, one per kind of node. They are served by the same application as the
     * figure ({@code src/main/resources/static/icons}), and the path is relative so that it resolves
     * against whatever the client is served from. The height is given in <code>em</code>, so an icon
     * grows with the font of a figure.
     */
    /** the icon of each kind of node: the file it is in, and its width for a height of 1em */
    private static final String[] COMPONENT_ICON = {"puzzle-icon.svg", "1.05"};
    private static final String[] VULNERABILITY_ICON = {"spark-icon.svg", "0.67"};
    private static final String[] LICENSE_ICON = {"scale-icon.svg", "1.2"};

    /**
     * The icon of a node, as an image in front of the label.
     *
     * <p>mermaid sets <code>display:flex</code> and <code>width:100%</code> on an image inside a label,
     * which would put the icon on a line of its own, stretched across the node -- and it sets them on the
     * element, so a style on the image cannot win. The image is therefore wrapped in a box of its own,
     * sized in <code>em</code>: the image fills that box, and the box is what keeps the icon inline, at
     * the height of the text, and in proportion.</p>
     *
     * <p>That box also carries what the node stands for: <code>data-kind</code> is component,
     * vulnerability or license, <code>data-id</code> is the id that addresses it in the API,
     * <code>data-link</code> is the page it is described on where {@link LinkResolver} found one -- the
     * same url the <code>*link</code> endpoints return, so that the menu of the client can offer it
     * without asking for it again -- and <code>data-loc</code> is where in the SBOM source document this
     * node was defined, in the form the <code>source</code> endpoint takes as its <code>lines</code>
     * parameter. A node the document does not locate carries no <code>data-loc</code>, and the client
     * does not offer the source of it, exactly as it does not offer a website for a node that has none.
     * A copy of a component carries the id, the link and the lines of the component itself, so asking for
     * the details or the source of a copy asks for those of the component. None of the attributes is part
     * of the text of the label.</p>
     */
    private String iconHtml(Node node) {
        String[] icon = COMPONENT_ICON;
        String kind = "component";
        if (node.kind == Kind.VULNERABILITY) {
            icon = VULNERABILITY_ICON;
            kind = "vulnerability";
        } else if (node.kind == Kind.LICENSE) {
            icon = LICENSE_ICON;
            kind = "license";
        }
        String link = node.link == null ? "" : " data-link='" + attribute(node.link) + "'";
        String location = node.location == null || node.location.isEmpty()
                ? "" : " data-loc='" + attribute(node.location) + "'";
        return "<span data-kind='" + kind + "' data-id='" + attribute(node.detailId) + "'" + link + location
             + " style='display:inline-block;width:" + icon[1] + "em;height:1em;"
             + "vertical-align:-0.12em;margin-right:0.4em'>"
             + "<img src='icons/" + icon[0] + "' alt='" + kind + "' style='height:100%'/></span>";
    }

    /**
     * Where the component declares this license: the places the document defines the license that lie
     * within the entries the document has for the component. A license is one node however many
     * components declare it, and the figure draws it once per component -- so what a drawn license node
     * points at is the declaration that belongs to the component it hangs off.
     *
     * <p>Falls back to every place the license is defined, for a document whose layout is not known or
     * whose licenses are declared outside the entry of the component that uses them.</p>
     */
    private List<Location> declarationsIn(License license, Component component) {
        List<Location> declarations =
                Location.within(license.getLocations(), component.getEntryLocations());
        return declarations.isEmpty() ? license.getLocations() : declarations;
    }

    /** Escapes a value for an attribute that is delimited by single quotes. */
    private String attribute(String value) {
        return value == null ? "" : escape(value).replace("'", "&#39;");
    }

    /** Finds the page a component, a vulnerability or a license is described on. */
    private final LinkResolver links = new LinkResolver();

    /** The kind of a node in the figure. */
    private enum Kind { APPLICATION, COMPONENT, VULNERABILITY, LICENSE }

    /** Whether a component is a test dependency or not. */
    private enum Scope { RUNTIME, TEST }

    /** How a vulnerability was assessed, most severe first. */
    private enum State { ACTIVE, FALSE_POSITIVE, RESOLVED, NONE }

    /** A node of the figure. */
    private static final class Node {
        private String id;
        private Kind kind;
        private String label;
        private String componentId;
        /** the id this node is addressed by in the API: a purl, a CVE id, a license short name */
        private String detailId;
        private int copyNumber = 1;
        private int copyCount = 1;
        private boolean omitted;
        private Scope scope = Scope.RUNTIME;
        private State state = State.NONE;
        private String link;
        /** where this node was defined in the SBOM source document, e.g. "12-30" or "12-30,45-48" */
        private String location;
        private int rank;
    }

    /** An edge of the figure. */
    private static final class Edge {
        private final String from;
        private final String to;
        Edge(String from, String to) {
            this.from = from;
            this.to = to;
        }
    }

    /**
     * Renders an SBOM as a mermaid flowchart.
     *
     * @param sbom the SBOM, must have a root component
     * @return the mermaid source, without the enclosing markdown code fence
     */
    public String generate(Sbom sbom) {
        return generate(sbom, true);
    }

    /**
     * Renders an SBOM as a mermaid flowchart, with or without its test dependencies.
     *
     * <p>Leaving the test dependencies out removes the components the model flagged with
     * {@link Component#isTest()} and everything the figure only reached through them -- their copies,
     * their licenses and their vulnerabilities included. What is left is what the program ships. Copy
     * numbers, the edges and the size of the figure are those of the smaller graph, so
     * <code>&lt;&lt;copy N/M&gt;&gt;</code> counts what is drawn rather than what was left out.</p>
     *
     * @param sbom the SBOM, must have a root component
     * @param includeTests whether to draw the test dependencies
     * @return the mermaid source, without the enclosing markdown code fence
     */
    public String generate(Sbom sbom, boolean includeTests) {
        if (sbom == null || sbom.getRoot() == null) {
            throw new IllegalArgumentException("cannot render an SBOM without a root component");
        }
        long start = System.currentTimeMillis();
        List<Node> nodes = new ArrayList<>();
        List<Edge> edges = new ArrayList<>();
        unfold(sbom.getRoot(), nodes, edges, includeTests);
        countCopies(nodes);
        String source = render(nodes, edges);
        LOGGER.info("rendered {} as a mermaid figure: {} nodes, {} edges, {} test dependencies, in {}ms",
                new Object[] {sbom.getSource(), Integer.valueOf(nodes.size()),
                Integer.valueOf(edges.size()), includeTests ? "with" : "without",
                Long.valueOf(System.currentTimeMillis() - start)});
        return source;
    }

    // ---------------------------------------------------------------- unfolding the graph into a tree

    private void unfold(Component root, List<Node> nodes, List<Edge> edges, boolean includeTests) {
        Map<Component,Boolean> expanded = new IdentityHashMap<>();
        Set<String> withVulnerabilities = new LinkedHashSet<>();
        Set<List<String>> withLicenses = new LinkedHashSet<>();
        visit(root, null, true, nodes, edges, expanded, withVulnerabilities, withLicenses,
                includeTests);
    }

    private void visit(Component component, String parentNodeId, boolean isRoot, List<Node> nodes,
                       List<Edge> edges, Map<Component,Boolean> expanded, Set<String> withVulnerabilities,
                       Set<List<String>> withLicenses, boolean includeTests) {
        Component canonical = component.getCanonicalComponent();
        String componentId = canonical.getId();
        if (!includeTests && !isRoot && canonical.isTest()) {
            // a test dependency is not drawn at all, and neither is what hangs off it -- a component it
            // shares with the rest of the program is still drawn, the figure reaches it the other way
            return;
        }

        Node node = new Node();
        node.id = "n" + (nodes.size() + 1);
        node.kind = isRoot ? Kind.APPLICATION : Kind.COMPONENT;
        node.label = label(component);
        node.componentId = componentId;
        // a copy carries the id of the component it is a copy of
        node.detailId = componentId;
        // a component is drawn as a test dependency if and only if the model flagged it as one, see
        // io.sbomble.model.Scopes -- and every copy of it is drawn that way, it is the same component
        node.scope = canonical.isTest() ? Scope.TEST : Scope.RUNTIME;
        node.state = stateOf(canonical);
        node.link = links.forComponent(canonical);
        // every entry the document has for this component, its duplicates included: a copy of a component
        // is a usage context and not an entry, so every copy points at the same entries
        node.location = Location.format(canonical.getEntryLocations());
        nodes.add(node);
        if (parentNodeId != null) {
            edges.add(new Edge(parentNodeId, node.id));
        }

        // keyed by the entry, not by the component it is an entry for, so that every listing is expanded.
        // This also breaks cycles: a back edge reaches an entry that is already expanded.
        boolean expand = !expanded.containsKey(component);
        if (!expand) {
            node.omitted = !component.getDependencies().isEmpty();
            return;
        }
        expanded.put(component, Boolean.TRUE);

        // a vulnerability affects a component, not a listing of it, so it is drawn under the first node
        // expanded for that component and not again under the others
        if (withVulnerabilities.add(componentId)) {
            for (Vulnerability vulnerability : canonical.getVulnerabilities()) {
                Node vulnerabilityNode = new Node();
                vulnerabilityNode.id = "n" + (nodes.size() + 1);
                vulnerabilityNode.kind = Kind.VULNERABILITY;
                vulnerabilityNode.label = vulnerability.getId();
                vulnerabilityNode.detailId = vulnerability.getId();
                vulnerabilityNode.state = stateOf(vulnerability);
                vulnerabilityNode.link = links.forVulnerability(vulnerability);
                vulnerabilityNode.location = Location.format(vulnerability.getLocations());
                nodes.add(vulnerabilityNode);
                edges.add(new Edge(node.id, vulnerabilityNode.id));
            }
        }

        // a listing draws the licenses it states, labelled with the short name the license is known by,
        // unless a listing of the same component stated the same set
        Set<License> licenses = licensesOf(component);
        if (withLicenses.add(licenseKey(componentId, licenses))) {
            for (License license : licenses) {
                Node licenseNode = new Node();
                licenseNode.id = "n" + (nodes.size() + 1);
                licenseNode.kind = Kind.LICENSE;
                licenseNode.label = license.getId();
                licenseNode.detailId = license.getId();
                licenseNode.link = links.forLicense(license);
                // a license node of the figure is drawn under one component, so it points at where that
                // component declares it -- the declarations that lie inside the entries of this
                // component -- and at every declaration of the license only when none of them can be
                // attributed to it
                licenseNode.location = Location.format(declarationsIn(license, component));
                nodes.add(licenseNode);
                edges.add(new Edge(node.id, licenseNode.id));
            }
        }

        for (Component dependency : component.getDependencies()) {
            visit(dependency, node.id, false, nodes, edges, expanded, withVulnerabilities, withLicenses,
                    includeTests);
        }
    }

    /** Assigns the copy numbers: M is the number of nodes of a component, N counts them in figure order. */
    private void countCopies(List<Node> nodes) {
        Map<String,Integer> counts = new HashMap<>();
        for (Node node : nodes) {
            if (node.componentId != null) {
                Integer count = counts.get(node.componentId);
                counts.put(node.componentId, Integer.valueOf(count == null ? 1 : count.intValue() + 1));
            }
        }
        Map<String,Integer> seen = new HashMap<>();
        for (Node node : nodes) {
            if (node.componentId == null) {
                continue;
            }
            Integer count = counts.get(node.componentId);
            Integer previous = seen.get(node.componentId);
            int number = previous == null ? 1 : previous.intValue() + 1;
            seen.put(node.componentId, Integer.valueOf(number));
            node.copyCount = count.intValue();
            node.copyNumber = number;
            if (node.copyCount == 1) {
                // a component that occurs once has nothing to omit and gets no copy line
                node.omitted = false;
            }
        }
    }

    private String label(Component component) {
        Component canonical = component.getCanonicalComponent();
        String name = component.getName() != null ? component.getName() : canonical.getName();
        String version = component.getVersion() != null ? component.getVersion() : canonical.getVersion();
        if (name == null || name.trim().isEmpty()) {
            return canonical.getId();
        }
        return version == null || version.trim().isEmpty() ? name : name + "@" + version;
    }

    // ---------------------------------------------------------------- what a node shows

    /**
     * The licenses of a component: the ones this entry declared, or those of the component it duplicates
     * where the entry declared none.
     */
    private Set<License> licensesOf(Component component) {
        return component.getLicenses().isEmpty()
               ? component.getCanonicalComponent().getLicenses()
               : component.getLicenses();
    }

    /**
     * A component and the sorted ids of the licenses a listing of it declares, so that two listings can be
     * compared by what they declare. A list rather than a joined string: a license id may contain any
     * character, a comma and a space included, and a generated component id contains a space.
     */
    private List<String> licenseKey(String componentId, Set<License> licenses) {
        Set<String> ids = new TreeSet<>();
        for (License license : licenses) {
            ids.add(license.getId());
        }
        List<String> key = new ArrayList<>(ids.size() + 1);
        key.add(componentId);
        key.addAll(ids);
        return key;
    }

    /** The most severe state among the vulnerabilities of a component. */
    private State stateOf(Component component) {
        State state = State.NONE;
        for (Vulnerability vulnerability : component.getCanonicalComponent().getVulnerabilities()) {
            State candidate = stateOf(vulnerability);
            if (candidate.ordinal() < state.ordinal()) {
                state = candidate;
            }
        }
        return state;
    }

    /** The state of a vulnerability, taken from the VEX analysis recorded in the SBOM. */
    private State stateOf(Vulnerability vulnerability) {
        Object analysis = vulnerability.getProperty("analysis");
        if (analysis instanceof Map) {
            Object state = ((Map<?,?>) analysis).get("state");
            if (state != null) {
                String value = state.toString().trim().toLowerCase(Locale.ROOT).replace('-', '_');
                if ("not_affected".equals(value) || "false_positive".equals(value)) {
                    return State.FALSE_POSITIVE;
                }
                if (value.startsWith("resolved")) {
                    return State.RESOLVED;
                }
            }
        }
        return State.ACTIVE;
    }

    // ---------------------------------------------------------------- rendering

    private String render(List<Node> nodes, List<Edge> edges) {
        rank(nodes, edges);
        List<Node> ordered = order(nodes);
        StringBuilder builder = new StringBuilder();
        builder.append(initDirective(nodes)).append('\n');
        builder.append("flowchart LR\n");
        for (Node node : ordered) {
            boolean round = node.kind == Kind.VULNERABILITY || node.kind == Kind.LICENSE;
            builder.append("    ").append(node.id);
            // vulnerabilities and licenses are round (stadium) nodes, components are rectangles
            builder.append(round ? "([\"" : "[\"");
            builder.append(labelHtml(node));
            builder.append(round ? "\"])" : "\"]");
            builder.append('\n');
        }
        builder.append('\n');
        for (Edge edge : edges) {
            builder.append("    ").append(edge.from).append(" --> ").append(edge.to).append('\n');
        }
        builder.append('\n');

        Map<String,String> definitions = classDefinitions();
        Map<String,List<String>> members = new LinkedHashMap<>();
        for (String name : definitions.keySet()) {
            members.put(name, new ArrayList<String>());
        }
        for (Node node : ordered) {
            members.get(classOf(node)).add(node.id);
        }
        List<String> used = new ArrayList<>();
        for (Map.Entry<String,List<String>> entry : members.entrySet()) {
            if (!entry.getValue().isEmpty()) {
                used.add(entry.getKey());
            }
        }
        for (String name : used) {
            builder.append("    classDef ").append(name).append(' ').append(definitions.get(name))
                   .append(";\n");
        }
        for (String name : used) {
            builder.append("    class ").append(String.join(",", members.get(name))).append(' ')
                   .append(name).append(";\n");
        }
        // No node opens its page on a click, and the figure carries no mermaid click directive: a click
        // means the same thing on every node, which is to select it, and the client does that itself. The
        // page a node is described on is carried by the node (see iconHtml) and offered by the menu a
        // right click opens.
        return builder.toString();
    }

    /** The declaration order: the root, then the components, the vulnerabilities and the licenses. */
    private List<Node> order(List<Node> nodes) {
        List<Node> ordered = new ArrayList<>();
        for (Kind kind : new Kind[] {Kind.APPLICATION, Kind.COMPONENT, Kind.VULNERABILITY, Kind.LICENSE}) {
            for (Node node : nodes) {
                if (node.kind == kind) {
                    ordered.add(node);
                }
            }
        }
        return ordered;
    }

    /**
     * The label of a node: its lines, escaped, with the icon of its kind in front of the line that names
     * the node -- not in front of the copy annotation above it.
     */
    private String labelHtml(Node node) {
        List<String> lines = new ArrayList<>();
        if (node.copyCount > 1) {
            lines.add("<<copy " + node.copyNumber + "/" + node.copyCount + ">>");
        }
        int name = lines.size();
        lines.add(node.label);
        if (node.omitted) {
            lines.add("dependencies omitted");
        }
        List<String> escaped = new ArrayList<>();
        for (String line : lines) {
            escaped.add(escape(line));
        }
        escaped.set(name, iconHtml(node) + escaped.get(name));
        return String.join("<br/>", escaped);
    }

    private String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                   .replace("\"", "&quot;").replace("\n", " ");
    }

    private Map<String,String> classDefinitions() {
        Map<String,String> definitions = new LinkedHashMap<>();
        definitions.put("app", style(WHITE, BLACK, 2, BLACK, true));
        definitions.put("runtime", style(LIGHT_BLUE, BLACK, 1, BLACK, false));
        definitions.put("test", style(LIGHT_GREY, BLACK, 1, BLACK, false));
        definitions.put("runtimeActive", style(LIGHT_BLUE, RED, 3, RED, true));
        definitions.put("testActive", style(LIGHT_GREY, RED, 3, RED, true));
        definitions.put("appActive", style(WHITE, RED, 3, RED, true));
        definitions.put("runtimeFP", style(LIGHT_BLUE, PURPLE, 3, PURPLE, true));
        definitions.put("testFP", style(LIGHT_GREY, PURPLE, 3, PURPLE, true));
        definitions.put("appFP", style(WHITE, PURPLE, 3, PURPLE, true));
        definitions.put("cveActive", style(WHITE, RED, 3, RED, true));
        definitions.put("cveFP", style(WHITE, PURPLE, 3, PURPLE, true));
        definitions.put("cveResolved", style(WHITE, BLACK, 1, BLACK, false));
        definitions.put("license", style(LIGHT_ORANGE, DARK_BLUE, 2, DARK_BLUE, false));
        return definitions;
    }

    private String style(String fill, String stroke, int strokeWidth, String color, boolean bold) {
        StringBuilder builder = new StringBuilder();
        builder.append("fill:").append(fill).append(",stroke:").append(stroke)
               .append(",stroke-width:").append(strokeWidth).append("px,color:").append(color);
        if (bold) {
            builder.append(",font-weight:bold");
        }
        return builder.toString();
    }

    private String classOf(Node node) {
        if (node.kind == Kind.LICENSE) {
            return "license";
        }
        if (node.kind == Kind.VULNERABILITY) {
            if (node.state == State.FALSE_POSITIVE) {
                return "cveFP";
            }
            return node.state == State.RESOLVED ? "cveResolved" : "cveActive";
        }
        String base = node.kind == Kind.APPLICATION ? "app"
                    : (node.scope == Scope.TEST ? "test" : "runtime");
        if (node.state == State.ACTIVE) {
            return base + "Active";
        }
        if (node.state == State.FALSE_POSITIVE) {
            return base + "FP";
        }
        return base;
    }

    // ---------------------------------------------------------------- sizing

    /** The rank of a node is its distance from the root, used to measure the figure. */
    private void rank(List<Node> nodes, List<Edge> edges) {
        Map<String,Node> byId = new HashMap<>();
        for (Node node : nodes) {
            byId.put(node.id, node);
        }
        for (Edge edge : edges) {
            Node from = byId.get(edge.from);
            Node to = byId.get(edge.to);
            if (from != null && to != null) {
                to.rank = from.rank + 1;
            }
        }
    }

    /**
     * Mermaid sizing: the fit-to-container scaling is turned off (it shrinks a wide graph to a thumbnail),
     * and the font and the spacing grow with the figure so that labels stay legible when it is zoomed to
     * fit.
     */
    private String initDirective(List<Node> nodes) {
        Map<Integer,Integer> perRank = new HashMap<>();
        int depth = 1;
        for (Node node : nodes) {
            Integer rank = Integer.valueOf(node.rank);
            Integer count = perRank.get(rank);
            perRank.put(rank, Integer.valueOf(count == null ? 1 : count.intValue() + 1));
            depth = Math.max(depth, node.rank + 1);
        }
        int width = 1;
        for (Integer count : perRank.values()) {
            width = Math.max(width, count.intValue());
        }
        int span = Math.max(width, depth);
        int fontSize = clamp(15 + 0.45 * span, 16, 30);
        int nodeSpacing = clamp(0.9 * fontSize + 0.6 * width, 30, 90);
        int rankSpacing = clamp(1.3 * fontSize + 4.0 * depth, 55, 170);
        return "%%{init: {\"flowchart\":{\"useMaxWidth\":false,\"nodeSpacing\":" + nodeSpacing
             + ",\"rankSpacing\":" + rankSpacing + ",\"padding\":8,\"wrappingWidth\":100000},"
             + "\"themeVariables\":{\"fontSize\":\"" + fontSize + "px\"}}}%%";
    }

    private int clamp(double value, int minimum, int maximum) {
        return Math.max(minimum, Math.min(maximum, (int) Math.round(value)));
    }
}
