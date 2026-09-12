/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Decides which components are test dependencies -- used to build or to test the program, but not part of
 * what is shipped. The result is the {@link Component#isTest()} flag, which is false for every component
 * until one of three rules sets it.
 *
 * <ol>
 * <li><b>What the document says.</b> A document that records the scope of a dependency is believed:
 *     the <code>TEST_DEPENDENCY_OF</code> relationships of SPDX, and the scope a CycloneDX document
 *     records as a property of a component (the CycloneDX maven plugin writes
 *     <code>cdx:maven:package:scope = test</code>). This rule is applied while the document is parsed,
 *     see the two parsers; {@link #hasDeclaredTestScope(Component)} is what they ask.</li>
 * <li><b>What the component is.</b> Documents often record no scope at all -- a container scanner has no
 *     idea what a maven scope is -- so a component whose id matches one of the test frameworks in
 *     {@value #TEST_FRAMEWORKS} is a test dependency as well.</li>
 * <li><b>Where it can be reached from.</b> A component that can only be reached from the root through a
 *     component flagged by the first two rules is a test dependency too: nothing that ships uses it. A
 *     component that is also reachable some other way is not, however far it is from the root.</li>
 * </ol>
 *
 * <p>A {@link DuplicatedComponent} has no flag of its own, it answers for the component it duplicates.</p>
 *
 * @author jens dietrich
 */
public final class Scopes {

    /** The logger used by the scope analysis. */
    public static final Logger LOGGER = LoggerFactory.getLogger(Scopes.class);

    /** The resource that lists the test frameworks, one regular expression per line. */
    public static final String TEST_FRAMEWORKS = "/masterdata/test-frameworks.regex";

    private static final List<Pattern> PATTERNS = load();

    private Scopes() {}

    /**
     * Applies the rules that are not applied while parsing -- the test frameworks and what can only be
     * reached through a test dependency -- to a model that has just been imported.
     *
     * @param model the model, must not be null
     * @param root the component the document is about, the point everything is reachable from
     */
    public static void apply(DomainModel model, Component root) {
        if (model == null) {
            return;
        }
        int declared = 0;
        int frameworks = 0;
        for (Component component : model.getComponents().values()) {
            if (component.isTest()) {
                declared++;                                        // rule 1, set while parsing
            } else if (isTestFramework(component.getId())) {
                component.setTest(true);                            // rule 2
                frameworks++;
            }
        }
        int unreachable = markWhatOnlyTestsReach(model, root);      // rule 3
        LOGGER.info("test dependencies: {} recorded by the document, {} test frameworks, {} reachable "
                + "only through those", new Object[] {Integer.valueOf(declared), Integer.valueOf(frameworks),
                Integer.valueOf(unreachable)});
    }

    /**
     * Rule 3: a component that the root reaches only by passing through a test dependency is a test
     * dependency as well. This is decided by reaching out from the root twice, once stopping at every
     * test dependency and once not stopping at all -- a component the second walk reaches and the first
     * one does not has no way to the root that avoids the tests.
     *
     * <p>A component that neither walk reaches is left alone. It is not connected to the root at all,
     * and nothing can be concluded from paths that do not exist.</p>
     *
     * @return the number of components this rule flagged
     */
    private static int markWhatOnlyTestsReach(DomainModel model, Component root) {
        if (root == null) {
            return 0;
        }
        Set<Component> avoidingTests = reach(root, true);
        Set<Component> anyPath = reach(root, false);
        int flagged = 0;
        for (Component component : model.getComponents().values()) {
            if (!component.isTest() && anyPath.contains(component) && !avoidingTests.contains(component)) {
                component.setTest(true);
                flagged++;
            }
        }
        return flagged;
    }

    /** The components reachable from the root, optionally stopping at every test dependency. */
    private static Set<Component> reach(Component root, boolean stopAtTests) {
        Set<Component> reached = Collections.newSetFromMap(new IdentityHashMap<Component,Boolean>());
        Component start = root.getCanonicalComponent();
        if (stopAtTests && start.isTest()) {
            return reached;
        }
        Deque<Component> pending = new ArrayDeque<>();
        reached.add(start);
        pending.add(start);
        while (!pending.isEmpty()) {
            for (Component dependency : pending.poll().getDependencies()) {
                Component component = dependency.getCanonicalComponent();
                if (stopAtTests && component.isTest()) {
                    continue;
                }
                if (reached.add(component)) {
                    pending.add(component);
                }
            }
        }
        return reached;
    }

    /**
     * Rule 2: true if the id of a component is the id of a test framework, i.e. it matches one of the
     * patterns in {@value #TEST_FRAMEWORKS}.
     */
    public static boolean isTestFramework(String id) {
        if (id == null || id.trim().isEmpty()) {
            return false;
        }
        String value = id.trim();
        for (Pattern pattern : PATTERNS) {
            if (pattern.matcher(value).find()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Rule 1: true if the document records this component as a test dependency. CycloneDX has no field
     * for the scope of a dependency, tools write it as a property of the component instead -- the
     * CycloneDX maven plugin as <code>cdx:maven:package:scope</code>, others under names of their own --
     * so every property whose name mentions a scope is read, plus a <code>scope</code> of the component
     * itself for the documents that put it there.
     */
    public static boolean hasDeclaredTestScope(Component component) {
        if (component == null) {
            return false;
        }
        if (isTest(component.getProperty("scope"))) {
            return true;
        }
        Object properties = component.getProperty("properties");
        if (properties instanceof List) {
            for (Object entry : (List<?>) properties) {
                if (!(entry instanceof Map)) {
                    continue;
                }
                Map<?,?> property = (Map<?,?>) entry;
                Object name = property.get("name");
                if (name != null && name.toString().toLowerCase(Locale.ROOT).contains("scope")
                    && isTest(property.get("value"))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isTest(Object value) {
        return value != null && "test".equalsIgnoreCase(value.toString().trim());
    }

    /** The patterns that are read from {@value #TEST_FRAMEWORKS}. */
    public static List<Pattern> getTestFrameworkPatterns() {
        return Collections.unmodifiableList(PATTERNS);
    }

    private static List<Pattern> load() {
        List<Pattern> patterns = new ArrayList<>();
        try (InputStream in = Scopes.class.getResourceAsStream(TEST_FRAMEWORKS)) {
            if (in == null) {
                LOGGER.error("the resource {} does not exist, test frameworks will not be recognised",
                        TEST_FRAMEWORKS);
                return patterns;
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                String expression = line.trim();
                if (expression.isEmpty() || expression.startsWith("#")) {
                    continue;
                }
                try {
                    patterns.add(Pattern.compile(expression, Pattern.CASE_INSENSITIVE));
                } catch (PatternSyntaxException x) {
                    LOGGER.error("{} is not a regular expression and is ignored, see {}", expression,
                            TEST_FRAMEWORKS);
                }
            }
            LOGGER.info("{} test frameworks can be recognised, read from {}",
                    Integer.valueOf(patterns.size()), TEST_FRAMEWORKS);
        } catch (IOException x) {
            LOGGER.error("the resource " + TEST_FRAMEWORKS + " could not be read", x);
        }
        return patterns;
    }
}
