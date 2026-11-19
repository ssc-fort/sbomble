/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Sbom;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for rendering the domain model as a mermaid flowchart.
 *
 * @author jens dietrich
 */
public class MermaidGeneratorTest {

    private static final Pattern DECLARATION = Pattern.compile("^ {4}(n\\d+)[\\[(]", Pattern.MULTILINE);
    private static final Pattern EDGE = Pattern.compile("^ {4}(n\\d+) --> (n\\d+)$", Pattern.MULTILINE);

    private final MermaidGenerator generator = new MermaidGenerator();

    private String render(String resource) throws Exception {
        DomainModel model = TestResources.model(resource);
        return generator.generate(model.getSbom());
    }

    // ---------------------------------------------------------------- the shape of the output

    @Test
    public void testInitDirectiveAndDirection() throws Exception {
        String[] lines = render(TestResources.DUPLICATES_CYCLONEDX_JSON).split("\n");
        assertTrue(lines[0].startsWith("%%{init: {\"flowchart\":"), lines[0]);
        // the fit-to-container scaling is off, and labels never wrap
        assertTrue(lines[0].contains("\"useMaxWidth\":false"), lines[0]);
        assertTrue(lines[0].contains("\"wrappingWidth\":100000"), lines[0]);
        assertTrue(lines[0].contains("\"fontSize\":"), lines[0]);
        assertEquals("flowchart LR", lines[1]);
    }

    @Test
    public void testRootIsTheApplicationNode() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertTrue(hasNode(mermaid, "duplicates-demo@1.0.0"), mermaid);
        assertTrue(mermaid.contains("    classDef app fill:#FFFFFF,stroke:#000000,stroke-width:2px,"
                + "color:#000000,font-weight:bold;"), mermaid);
        assertTrue(mermaid.contains("    class n1 app;"), mermaid);
    }

    @Test
    public void testComponentsAreRectanglesWithNameAndVersion() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertTrue(hasNode(mermaid, "middleware@2.1.0"), mermaid);
        assertTrue(mermaid.contains("    classDef runtime fill:#ADD8E6,stroke:#000000,stroke-width:1px,"
                + "color:#000000;"), mermaid);
    }

    @Test
    public void testEveryComponentOfTheSbomOccursInTheFigure() throws Exception {
        String mermaid = render(TestResources.FLASK_CYCLONEDX_JSON);
        String[] names = {"Flask@2.3.3", "Jinja2@3.1.6", "MarkupSafe@3.0.3", "Werkzeug@3.1.8",
                "blinker@1.9.0", "click@8.4.2", "itsdangerous@2.2.0", "certifi@2026.7.22",
                "charset-normalizer@3.5.1", "idna@3.19", "requests@2.31.0", "urllib3@2.7.0",
                "setuptools@79.0.1", "pip@24.0"};
        for (String name : names) {
            assertTrue(mermaid.contains(name), "the figure does not contain " + name);
        }
    }

    /** Every edge must connect two nodes that are declared, and no node may be declared twice. */
    @Test
    public void testTheFigureIsStructurallySound() throws Exception {
        String mermaid = render(TestResources.FLASK_CYCLONEDX_JSON);
        Set<String> declared = new HashSet<>();
        Matcher declaration = DECLARATION.matcher(mermaid);
        while (declaration.find()) {
            assertTrue(declared.add(declaration.group(1)), "declared twice: " + declaration.group(1));
        }
        assertFalse(declared.isEmpty());
        Matcher edge = EDGE.matcher(mermaid);
        int edges = 0;
        while (edge.find()) {
            assertTrue(declared.contains(edge.group(1)), "undeclared node " + edge.group(1));
            assertTrue(declared.contains(edge.group(2)), "undeclared node " + edge.group(2));
            edges++;
        }
        // a tree: every node except the root has exactly one incoming edge
        assertEquals(declared.size() - 1, edges);
    }

    // ---------------------------------------------------------------- unfolding into a tree

    @Test
    public void testSharedComponentsAreUnfoldedIntoNumberedCopies() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        // commons-lang3 occurs twice: once as a dependency of the root, once via middleware
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>commons-lang3@3.12.0"), mermaid);
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>commons-lang3@3.12.0"), mermaid);
        // a component that occurs once gets no copy line
        assertTrue(hasNode(mermaid, "middleware@2.1.0"), mermaid);
    }

    @Test
    public void testOnlyTheFirstCopyIsExpanded() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component left = component(model, "pkg:test/left@1", "left", "1");
        Component right = component(model, "pkg:test/right@1", "right", "1");
        Component shared = component(model, "pkg:test/shared@1", "shared", "1");
        Component leaf = component(model, "pkg:test/leaf@1", "leaf", "1");
        root.addDependency(left);
        root.addDependency(right);
        left.addDependency(shared);
        right.addDependency(shared);
        shared.addDependency(leaf);

        String mermaid = generator.generate(sbom(root));
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>shared@1"), mermaid);
        // the second copy is a leaf and says so
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>shared@1<br/>dependencies omitted"),
                mermaid);
        // the shared subtree occurs exactly once
        assertEquals(1, occurrences(mermaid, "leaf@1\"]"));
    }

    /** A component that is its own transitive dependency must not make the renderer loop. */
    @Test
    public void testCyclesAreBroken() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component a = component(model, "pkg:test/a@1", "a", "1");
        Component b = component(model, "pkg:test/b@1", "b", "1");
        root.addDependency(a);
        a.addDependency(b);
        b.addDependency(a);

        String mermaid = generator.generate(sbom(root));
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>a@1"), mermaid);
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>a@1<br/>dependencies omitted"), mermaid);
        assertEquals(4, declarations(mermaid).size());
    }

    /** A duplicated component -- the same id listed twice in the document -- is a copy in the figure. */
    @Test
    public void testDuplicatedComponentsAreCopies() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_SPDX_JSON);
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>commons-lang3@3.12.0"), mermaid);
        assertTrue(hasNode(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>commons-lang3@3.12.0"), mermaid);
    }

    // ---------------------------------------------------------------- vulnerabilities

    @Test
    public void testVulnerabilitiesAreRoundNodesThatCarryTheirAdvisory() throws Exception {
        String mermaid = render(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        assertTrue(mermaid.matches("(?s).*\\n {4}n\\d+\\(\\[\"[^\"]*CVE-2021-44228\"\\]\\)\\n.*"), mermaid);
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                linkOf(mermaid, nodeOf(mermaid, "CVE-2021-44228")));
        // an advisory that is not a CVE is the record of the GitHub advisory database
        assertEquals("https://github.com/advisories/GHSA-p6mc-m468-83gg",
                linkOf(mermaid, nodeOf(mermaid, "GHSA-p6mc-m468-83gg")));
    }

    @Test
    public void testAffectedComponentsAreMarkedActive() throws Exception {
        String mermaid = render(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        assertTrue(mermaid.contains("    classDef runtimeActive fill:#ADD8E6,stroke:#D00000,"
                + "stroke-width:3px,color:#D00000,font-weight:bold;"), mermaid);
        assertTrue(mermaid.contains("    classDef cveActive fill:#FFFFFF,stroke:#D00000,"
                + "stroke-width:3px,color:#D00000,font-weight:bold;"), mermaid);
        assertEquals("runtimeActive", classOf(mermaid, nodeOf(mermaid, "log4j-core@2.14.1")));
        assertEquals("cveActive", classOf(mermaid, nodeOf(mermaid, "CVE-2021-44228")));
    }

    /** A vulnerability assessed as not affecting the application (VEX) is purple, not red. */
    @Test
    public void testFalsePositivesArePurple() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component library = component(model, "pkg:test/library@1", "library", "1");
        root.addDependency(library);
        Vulnerability vulnerability = model.resolveVulnerability("CVE-2024-0001");
        Map<String,Object> analysis = new LinkedHashMap<>();
        analysis.put("state", "not_affected");
        vulnerability.setProperty("analysis", analysis);
        library.addVulnerability(vulnerability);

        String mermaid = generator.generate(sbom(root));
        assertTrue(mermaid.contains("    classDef runtimeFP fill:#ADD8E6,stroke:#8000C0,"
                + "stroke-width:3px,color:#8000C0,font-weight:bold;"), mermaid);
        assertEquals("runtimeFP", classOf(mermaid, nodeOf(mermaid, "library@1")));
        assertEquals("cveFP", classOf(mermaid, nodeOf(mermaid, "CVE-2024-0001")));
    }

    /** A vulnerability occurs once per component, even when it was recorded several times. */
    @Test
    public void testVulnerabilitiesAreAttachedToTheFirstCopyOnly() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component left = component(model, "pkg:test/left@1", "left", "1");
        Component shared = component(model, "pkg:test/shared@1", "shared", "1");
        root.addDependency(left);
        root.addDependency(shared);
        left.addDependency(shared);
        shared.addVulnerability(model.resolveVulnerability("CVE-2024-0002"));

        String mermaid = generator.generate(sbom(root));
        assertEquals(1, occurrences(mermaid, "CVE-2024-0002\"]"));
    }

    /**
     * A vulnerability is drawn once, under the copy of the component that is expanded -- also when the
     * figure reaches a duplicated entry of that component first. A tool that emits the same component
     * many times with a fresh bom-ref each time makes that the normal case, and attaching the
     * vulnerabilities to the entry that happens to have been imported first would lose them.
     */
    @Test
    public void testVulnerabilitiesAreDrawnOnceUnderTheExpandedCopy() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component library = component(model, "pkg:test/library@1", "library", "1");
        Component duplicate = model.importComponent("pkg:test/library@1");
        assertTrue(duplicate.isDuplicate());
        // the duplicated entry is reached first, the component it duplicates second
        root.addDependency(duplicate);
        root.addDependency(library);
        library.addVulnerability(model.resolveVulnerability("CVE-2024-0003"));

        String mermaid = generator.generate(sbom(root));
        String expanded = nodeOf(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>library@1");
        String other = nodeOf(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>library@1");
        String vulnerability = nodeOf(mermaid, "CVE-2024-0003");
        assertEquals(1, occurrences(mermaid, "CVE-2024-0003\"]"));
        assertEquals(expanded + " --> " + vulnerability, edgeInto(mermaid, vulnerability));
        assertFalse(mermaid.contains(other + " --> " + vulnerability), mermaid);
    }

    /** A vulnerability the SBOM recorded for a duplicated entry still shows, once, on the component. */
    @Test
    public void testAVulnerabilityRecordedForADuplicateIsShownOnTheComponent() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component library = component(model, "pkg:test/library@1", "library", "1");
        Component duplicate = model.importComponent("pkg:test/library@1");
        root.addDependency(library);
        root.addDependency(duplicate);
        duplicate.addVulnerability(model.resolveVulnerability("CVE-2024-0004"));

        String mermaid = generator.generate(sbom(root));
        assertEquals(1, occurrences(mermaid, "CVE-2024-0004\"]"));
        String componentNode = nodeOf(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>library@1");
        String vulnerabilityNode = nodeOf(mermaid, "CVE-2024-0004");
        assertEquals(componentNode + " --> " + vulnerabilityNode, edgeInto(mermaid, vulnerabilityNode));
    }

    /** A real-world SBOM enriched by a vulnerability scanner: both findings must be in the figure. */
    @Test
    public void testVulnerabilitiesOfAnEnrichedSbom() throws Exception {
        String mermaid = render(TestResources.DALEQ_CYCLONEDX_JSON);

        String jsoup = nodeOf(mermaid, "jsoup@1.22.1");
        String jsoupAdvisory = nodeOf(mermaid, "GHSA-pmhh-3w7g-xqp8");
        assertEquals(jsoup + " --> " + jsoupAdvisory, edgeInto(mermaid, jsoupAdvisory));
        assertEquals("runtimeActive", classOf(mermaid, jsoup));

        String springCore = nodeOf(mermaid, "spring-core@7.0.5");
        String springAdvisory = nodeOf(mermaid, "GHSA-659m-px2c-25wj");
        assertEquals(springCore + " --> " + springAdvisory, edgeInto(mermaid, springAdvisory));
        assertEquals("runtimeActive", classOf(mermaid, springCore));

        assertEquals("https://github.com/advisories/GHSA-pmhh-3w7g-xqp8", linkOf(mermaid, jsoupAdvisory));
        assertEquals("https://github.com/advisories/GHSA-659m-px2c-25wj", linkOf(mermaid, springAdvisory));
    }

    /**
     * A document whose root and whose first module are both called "pom.xml" and carry no purl: the two
     * must not collapse into one component, or the figure is the root and one copy and the whole tree is
     * suppressed. Everything else in this document hangs off that module.
     */
    @Test
    public void testADocumentWhoseRootAndModuleShareAName() throws Exception {
        DomainModel model = TestResources.model(TestResources.YAMF_CYCLONEDX_JSON);
        String mermaid = generator.generate(model.getSbom());

        // the root and the module are two components, and the module is expanded
        assertEquals("pseudoid:component:pom.xml", model.getSbom().getRoot().getId());
        assertEquals(1, model.getSbom().getRoot().getDependencies().size());
        assertEquals("pseudoid:component:pom.xml:2",
                model.getSbom().getRoot().getDependencies().get(0).getId());
        assertFalse(mermaid.contains("dependencies omitted\"]\n\nn1"), mermaid);
        assertTrue(declarations(mermaid).size() > 150,
                "the figure has only " + declarations(mermaid).size() + " nodes");

        // every vulnerability of the document is in the figure, once
        assertEquals(10, model.getVulnerabilities().size());
        for (String id : model.getVulnerabilities().keySet()) {
            assertEquals(1, occurrences(mermaid, id + "\"])"), id + " is not in the figure once");
        }
    }

    /** Every component of a model must occur in its figure -- nothing may be silently suppressed. */
    @Test
    public void testEveryComponentOccursInTheFigure() throws Exception {
        for (String resource : TestResources.ALL) {
            DomainModel model = TestResources.model(resource);
            String mermaid = generator.generate(model.getSbom());
            for (Component component : model.getComponents().values()) {
                String label = label(component);
                assertTrue(mermaid.contains(label),
                        resource + ": the figure has no node for " + component.getId()
                        + " (label " + label + ")");
            }
        }
    }

    /** The label the figure uses for a component, the same rule the generator follows. */
    private String label(Component component) {
        String name = component.getName();
        String version = component.getVersion();
        String label = name == null || name.trim().isEmpty() ? component.getId()
                     : (version == null || version.trim().isEmpty() ? name : name + "@" + version);
        return label.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    // ---------------------------------------------------------------- licenses

    /** The licenses of a component are nodes of their own, labelled with the short name of the license. */
    @Test
    public void testLicensesAreNodes() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);

        // the first Apache-2.0 node is the licence of the root, and it hangs off the root
        String root = nodeOf(mermaid, "duplicates-demo@1.0.0");
        String apache = nodeOf(mermaid, "Apache-2.0");
        assertEquals("license", classOf(mermaid, apache));
        assertEquals(root + " --> " + apache, edgeInto(mermaid, apache));
        // a license is a round node, like a vulnerability
        assertTrue(mermaid.matches("(?s).*\\n {4}" + apache + "\\(\\[\"[^\"]*Apache-2.0\"\\]\\)\\n.*"),
                mermaid);

        // one node per license per listing that declares something new: the root, commons-lang3 and
        // legacy-utils declare Apache-2.0, middleware and legacy-utils declare MIT, and the second
        // listing of commons-lang3 declares what the first already shows
        assertEquals(3, occurrences(mermaid, "Apache-2.0\"])"));
        assertEquals(2, occurrences(mermaid, "MIT\"])"));
    }

    /** A license is light orange with a dark blue border and dark blue text. */
    @Test
    public void testLicenseNodesAreOrangeWithABlueBorder() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertTrue(mermaid.contains("    classDef license fill:#FFE0B2,stroke:#00008B,stroke-width:2px,"
                + "color:#00008B;"), mermaid);
        // the light blue of a component is not the colour of a license
        assertFalse(mermaid.contains("classDef license fill:#ADD8E6"), mermaid);
    }

    /**
     * Both listings of commons-lang3 declare Apache-2.0, so only the first draws it. A listing that
     * declares something else is drawn, see {@link FigureVisibilityTest}.
     */
    @Test
    public void testACopyDoesNotRepeatTheLicensesAlreadyDrawn() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        String first = nodeOf(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>commons-lang3@3.12.0");
        String second = nodeOf(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>commons-lang3@3.12.0");
        assertEquals(List.of("Apache-2.0"), licensesUnder(mermaid, first), mermaid);
        assertEquals(List.of(), licensesUnder(mermaid, second), mermaid);
    }

    /** The licenses the figure draws as children of this node, in the order they are drawn. */
    private List<String> licensesUnder(String mermaid, String nodeId) {
        List<String> licenses = new ArrayList<>();
        Matcher edge = Pattern.compile("^ {4}" + nodeId + " --> (n\\d+)$", Pattern.MULTILINE)
                              .matcher(mermaid);
        while (edge.find()) {
            String target = edge.group(1);
            Matcher label = Pattern.compile("^ {4}" + target + "\\(\\[\"[^\"]*?([^\">]*)\"\\]\\)$",
                                            Pattern.MULTILINE).matcher(mermaid);
            if (label.find() && "license".equals(classOf(mermaid, target))) {
                licenses.add(label.group(1));
            }
        }
        return licenses;
    }

    /** Every license of the model occurs in the figure. */
    @Test
    public void testEveryLicenseOccursInTheFigure() throws Exception {
        for (String resource : TestResources.ALL) {
            DomainModel model = TestResources.model(resource);
            String mermaid = generator.generate(model.getSbom());
            for (String license : model.getLicenses().keySet()) {
                assertTrue(mermaid.contains(escape(license) + "\"])"),
                        resource + ": the figure has no node for the license " + license);
            }
        }
    }

    // ---------------------------------------------------------------- icons

    /** The icon of a component goes in front of its name, not in front of the copy annotation. */
    @Test
    public void testTheIconIsInFrontOfTheName() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        // the copy annotation comes first, on its own line, and the icon sits in front of the name below it
        assertTrue(mermaid.matches("(?s).*\\[\"&lt;&lt;copy 1/2&gt;&gt;<br/><span data-kind='component'"
                + "[^\"]*commons-lang3@3\\.12\\.0\".*"), mermaid);
        // and no label of that component begins with the icon
        assertFalse(mermaid.contains("[\"<span data-kind='component' "
                + "data-id='pkg:maven/org.apache.commons"), mermaid);
    }

    /** Each kind of node carries the icon of its kind in front of its label. */
    @Test
    public void testLabelsCarryTheIconOfTheirKind() throws Exception {
        String mermaid = render(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        assertTrue(mermaid.contains("<img src='icons/puzzle-icon.svg' alt='component' style='height:100%'/>"),
                mermaid);
        assertTrue(mermaid.contains("<img src='icons/spark-icon.svg' alt='vulnerability' "
                + "style='height:100%'/>"), mermaid);
        // the icon sits in a box sized in em, so that it grows with the font of the figure
        assertTrue(mermaid.contains("style='display:inline-block;width:1.05em;height:1em;"
                + "vertical-align:-0.12em;margin-right:0.4em'"), mermaid);

        String licenses = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertTrue(licenses.contains("<img src='icons/scale-icon.svg' alt='license' style='height:100%'/>"),
                licenses);

        // every node carries exactly one icon
        assertEquals(declarations(mermaid).size(), occurrences(mermaid, "<img src='icons/"), mermaid);
    }

    // ---------------------------------------------------------------- what a node stands for

    /**
     * Every node says what it stands for and how the API addresses it, so that a client can ask for its
     * details: <code>data-kind</code> and <code>data-id</code> on the box the icon sits in.
     */
    @Test
    public void testNodesCarryTheirKindAndId() throws Exception {
        String mermaid = render(TestResources.VULNERABILITIES_CYCLONEDX_JSON);
        assertTrue(mermaid.contains("data-kind='component' "
                + "data-id='pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'"), mermaid);
        assertTrue(mermaid.contains("data-kind='vulnerability' data-id='CVE-2021-44228'"), mermaid);
        // one carrier per node, no more
        assertEquals(declarations(mermaid).size(), occurrences(mermaid, "data-kind='"));

        String licenses = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertTrue(licenses.contains("data-kind='license' data-id='Apache-2.0'"), licenses);
    }

    /** A license carries the page it is defined on. */
    @Test
    public void testLicensesCarryWhereTheyAreDefined() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        assertEquals("https://www.apache.org/licenses/LICENSE-2.0",
                linkOf(mermaid, nodeOf(mermaid, "Apache-2.0")));
        assertEquals("https://opensource.org/license/mit", linkOf(mermaid, nodeOf(mermaid, "MIT")));
    }

    /** A component carries the page it is described on, and so does every copy of it. */
    @Test
    public void testComponentsCarryTheirPage() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        String first = nodeOf(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>commons-lang3@3.12.0");
        String second = nodeOf(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>commons-lang3@3.12.0");
        assertEquals("https://central.sonatype.com/artifact/org.apache.commons/commons-lang3/3.12.0",
                linkOf(mermaid, first));
        // a copy is the same component, and is described on the same page
        assertEquals(linkOf(mermaid, first), linkOf(mermaid, second));
    }

    /**
     * No node opens its page on a click. A click means the same thing on every node -- it selects it --
     * and that is the client's to do, so the figure carries no click directive of any kind: mermaid would
     * turn the node into a link, which takes the click and, with a tooltip, covers the menu.
     */
    @Test
    public void testNoNodeIsALink() throws Exception {
        for (String document : TestResources.ALL) {
            String mermaid = render(document);
            assertFalse(mermaid.contains("click "), document + ":\n" + mermaid);
            assertFalse(mermaid.contains("_blank"), document + ":\n" + mermaid);
        }
    }

    /** A node sbomble cannot find a page for carries no link, and the client offers none. */
    @Test
    public void testNodesWithoutAPageCarryNoLink() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component other = component(model, "pkg:test/other@1", "other", "1");
        root.addDependency(other);

        String mermaid = generator.generate(sbom(root));
        assertFalse(mermaid.contains("data-link"), mermaid);
    }

    /**
     * A copy of a component carries the id of the component itself, so asking for the details of a copy
     * asks for the details of the component.
     */
    @Test
    public void testACopyCarriesTheIdOfItsComponent() throws Exception {
        String mermaid = render(TestResources.DUPLICATES_CYCLONEDX_JSON);
        String first = nodeOf(mermaid, "&lt;&lt;copy 1/2&gt;&gt;<br/>commons-lang3@3.12.0");
        String second = nodeOf(mermaid, "&lt;&lt;copy 2/2&gt;&gt;<br/>commons-lang3@3.12.0");
        assertEquals("pkg:maven/org.apache.commons/commons-lang3@3.12.0", idOf(mermaid, first));
        assertEquals(idOf(mermaid, first), idOf(mermaid, second));
    }

    /** An id is escaped for the attribute it is written into. */
    @Test
    public void testIdsAreEscapedInTheAttribute() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component odd = component(model, "pkg:test/a'b<c>@1", "odd", "1");
        root.addDependency(odd);

        String mermaid = generator.generate(sbom(root));
        assertEquals("pkg:test/a&#39;b&lt;c&gt;@1", idOf(mermaid, nodeOf(mermaid, "odd@1")));
    }

    /** The id a node carries, from the declaration of that node. */
    private String idOf(String mermaid, String nodeId) {
        Matcher matcher = Pattern.compile("^ {4}" + nodeId + "[\\[(]+\"[^\"]*data-id='([^']*)'",
                Pattern.MULTILINE).matcher(mermaid);
        assertTrue(matcher.find(), nodeId + " carries no id in\n" + mermaid);
        return matcher.group(1);
    }

    /** The icons the labels point at are served with the client. */
    @Test
    public void testTheIconsAreOnTheClasspath() {
        for (String icon : Arrays.asList("puzzle-icon.svg", "spark-icon.svg", "scale-icon.svg")) {
            assertNotNull(getClass().getResource("/static/icons/" + icon),
                    "src/main/resources/static/icons/" + icon + " is missing");
        }
    }

    private String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    // ---------------------------------------------------------------- scope

    /**
     * A component is drawn as a test dependency if, and only if, the model flagged it as one. Which
     * components those are is decided by {@link io.sbomble.model.Scopes} while a document is imported and
     * is tested by {@link ScopesTest}; the figure only reads the flag.
     */
    @Test
    public void testFlaggedComponentsAreGrey() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component library = component(model, "pkg:test/library@1", "library", "1");
        Component testLibrary = component(model, "pkg:test/junit@5", "junit", "5");
        testLibrary.setTest(true);
        root.addDependency(library);
        root.addDependency(testLibrary);

        String mermaid = generator.generate(sbom(root));
        assertTrue(mermaid.contains("    classDef test fill:#D3D3D3,stroke:#000000,stroke-width:1px,"
                + "color:#000000;"), mermaid);
        assertEquals("test", classOf(mermaid, nodeOf(mermaid, "junit@5")));
        assertEquals("runtime", classOf(mermaid, nodeOf(mermaid, "library@1")));
        // the root is the program itself, not a dependency of any kind
        assertEquals("app", classOf(mermaid, nodeOf(mermaid, "root@1")));
    }

    /** Every copy of a test dependency is drawn as one: a copy is the same component. */
    @Test
    public void testEveryCopyOfAFlaggedComponentIsGrey() throws Exception {
        DomainModel model = TestResources.model(TestResources.YAMF_CYCLONEDX_JSON);
        String mermaid = generator.generate(model.getSbom());
        int copies = 0;
        Matcher matcher = Pattern.compile("^ {4}(n\\d+)\\[\"[^\"]*junit-jupiter-engine@5\\.6\\.2",
                Pattern.MULTILINE).matcher(mermaid);
        while (matcher.find()) {
            assertEquals("test", classOf(mermaid, matcher.group(1)), matcher.group());
            copies++;
        }
        assertTrue(copies > 1, "yamf draws junit-jupiter-engine " + copies + " times");
    }

    /**
     * The figure can be drawn without the test dependencies: the flagged components go, and so does
     * everything the figure only reached through them. What is left is what the program ships, and it is
     * a figure in its own right -- every edge connects two nodes that are drawn.
     */
    @Test
    public void testTheFigureCanBeDrawnWithoutTheTestDependencies() throws Exception {
        for (String document : Arrays.asList(TestResources.YAMF_CYCLONEDX_JSON,
                                             TestResources.DALEQ_CYCLONEDX_JSON)) {
            Sbom sbom = TestResources.model(document).getSbom();
            String with = generator.generate(sbom, true);
            String without = generator.generate(sbom, false);

            assertTrue(with.contains("junit"), document);
            assertFalse(without.contains("junit"), document + " still draws junit:\n" + without);
            assertFalse(without.contains(" test;"), document + " still has a test node:\n" + without);
            assertTrue(declarations(without).size() < declarations(with).size(),
                    document + " lost no nodes");
            // what is not a test dependency is untouched
            assertTrue(hasNode(without, "guava@33.3.0-jre") || hasNode(without, "gson@2.13.2"), document);
            assertEveryEdgeConnectsDrawnNodes(without, document);
            assertEveryEdgeConnectsDrawnNodes(with, document);
        }
    }

    /** Drawing the test dependencies is what happens unless it is asked not to. */
    @Test
    public void testTheTestDependenciesAreDrawnByDefault() throws Exception {
        Sbom sbom = TestResources.model(TestResources.YAMF_CYCLONEDX_JSON).getSbom();
        assertEquals(generator.generate(sbom, true), generator.generate(sbom));
    }

    /** A component the program uses as well stays, however many test dependencies also reach it. */
    @Test
    public void testAComponentThatIsNotOnlyUsedByTestsStays() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "root", "1");
        Component library = component(model, "pkg:test/library@1", "library", "1");
        Component junit = component(model, "pkg:test/junit@5", "junit", "5");
        Component shared = component(model, "pkg:test/shared@1", "shared", "1");
        Component onlyForTests = component(model, "pkg:test/fixtures@1", "fixtures", "1");
        junit.setTest(true);
        root.addDependency(library);
        root.addDependency(junit);
        library.addDependency(shared);
        junit.addDependency(shared);
        junit.addDependency(onlyForTests);

        String without = generator.generate(sbom(root), false);
        assertFalse(hasNode(without, "junit@5"), without);
        assertFalse(hasNode(without, "fixtures@1"), without);
        assertTrue(hasNode(without, "library@1"), without);
        assertTrue(hasNode(without, "shared@1"), without);
    }

    /** No edge of a figure may point at a node that is not drawn. */
    private void assertEveryEdgeConnectsDrawnNodes(String mermaid, String document) {
        List<String> drawn = declarations(mermaid);
        Matcher edge = Pattern.compile("^ {4}(n\\d+) --> (n\\d+)$", Pattern.MULTILINE).matcher(mermaid);
        int edges = 0;
        while (edge.find()) {
            assertTrue(drawn.contains(edge.group(1)) && drawn.contains(edge.group(2)),
                    document + ": the edge " + edge.group() + " has an end that is not drawn");
            edges++;
        }
        assertTrue(edges > 0, document + " has no edges");
    }

    // ---------------------------------------------------------------- labels and errors

    @Test
    public void testLabelsAreEscaped() {
        DomainModel model = new DomainModel();
        Component root = component(model, "pkg:test/root@1", "a<b>&\"c\"", "1");
        String mermaid = generator.generate(sbom(root));
        assertTrue(hasNode(mermaid, "a&lt;b&gt;&amp;&quot;c&quot;@1"), mermaid);
    }

    @Test
    public void testAnSbomWithoutARootIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> generator.generate(null));
        assertThrows(IllegalArgumentException.class,
                () -> generator.generate(new Sbom("id", "CycloneDX", "1.6", "test.json")));
    }

    // ---------------------------------------------------------------- helpers

    private Component component(DomainModel model, String id, String name, String version) {
        Component component = model.importComponent(id);
        component.setProperty(Component.NAME, name);
        component.setProperty(Component.VERSION, version);
        return component;
    }

    private Sbom sbom(Component root) {
        Sbom sbom = new Sbom("urn:uuid:test", "CycloneDX", "1.6", "test.json");
        sbom.setRoot(root);
        return sbom;
    }

    /** The page a node is described on, as it is carried by the node. */
    private String linkOf(String mermaid, String nodeId) {
        Matcher matcher = Pattern.compile("^ {4}" + nodeId + "[\\[(]+\"[^\"]*data-link='([^']*)'",
                Pattern.MULTILINE).matcher(mermaid);
        assertTrue(matcher.find(), "the node " + nodeId + " carries no link in\n" + mermaid);
        return matcher.group(1);
    }

    /** The mermaid id of the node with the given label. */
    private String nodeOf(String mermaid, String label) {
        Matcher matcher = nodeMatcher(mermaid, label);
        assertTrue(matcher.find(), "no node with the label " + label + " in\n" + mermaid);
        return matcher.group(1);
    }

    /** True if the figure has a node with this label. */
    private boolean hasNode(String mermaid, String label) {
        return nodeMatcher(mermaid, label).find();
    }

    /**
     * Matches a node by the text of its label. The label carries the icon of its kind in front of the
     * line that names the node, so the lines of the label are matched one by one, and the last one has to
     * end the label.
     */
    private Matcher nodeMatcher(String mermaid, String label) {
        StringBuilder pattern = new StringBuilder("^ {4}(n\\d+)[\\[(]+\"");
        String[] lines = label.split("<br/>");
        for (String line : lines) {
            pattern.append("[^\"]*").append(Pattern.quote(line));
        }
        pattern.append("\"");
        return Pattern.compile(pattern.toString(), Pattern.MULTILINE).matcher(mermaid);
    }

    /** The class assigned to a node id. */
    private String classOf(String mermaid, String nodeId) {
        Matcher matcher = Pattern.compile("^ {4}class ([^ ]+) (\\w+);$", Pattern.MULTILINE)
                                 .matcher(mermaid);
        while (matcher.find()) {
            for (String id : matcher.group(1).split(",")) {
                if (id.equals(nodeId)) {
                    return matcher.group(2);
                }
            }
        }
        return null;
    }

    /** The single edge that leads into a node. */
    private String edgeInto(String mermaid, String nodeId) {
        Matcher matcher = EDGE.matcher(mermaid);
        while (matcher.find()) {
            if (matcher.group(2).equals(nodeId)) {
                return matcher.group(1) + " --> " + matcher.group(2);
            }
        }
        return null;
    }

    private List<String> declarations(String mermaid) {
        List<String> ids = new ArrayList<>();
        Matcher matcher = DECLARATION.matcher(mermaid);
        while (matcher.find()) {
            ids.add(matcher.group(1));
        }
        return ids;
    }

    private int occurrences(String text, String needle) {
        int count = 0;
        int index = text.indexOf(needle);
        while (index != -1) {
            count++;
            index = text.indexOf(needle, index + needle.length());
        }
        return count;
    }
}
