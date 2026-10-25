/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.DomainModel;
import io.sbomble.model.License;
import io.sbomble.model.LicenseDictionary;
import io.sbomble.sbom.LicenseExpressions;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the way the license field of an SBOM is read: {@link LicenseExpressions} splits it,
 * {@link LicenseDictionary} decides which license each part names.
 *
 * <p>Most of the cases here are regressions. The license field is written by tools that put the name a
 * project gave its license where an SPDX expression is expected, and reading such a name as an expression
 * produced licenses that are not licenses -- <code>Version 2.0</code>, <code>"Revised" License</code>,
 * <code>--- []</code>. Every string in the first section occurs in <code>example-sboms/daleq.json</code>,
 * which is the fixture <code>daleq-cyclonedx-1.6.json</code>.</p>
 *
 * @author jens dietrich
 */
public class LicensesTest {

    // ---------------------------------------------------------------- the license field

    @Test
    public void testAnExpressionIsSplitIntoItsLicenses() {
        assertEquals(Arrays.asList("MIT"), LicenseExpressions.split("(MIT)"));
        assertEquals(Arrays.asList("MIT", "Apache-2.0"), LicenseExpressions.split("MIT OR Apache-2.0"));
        assertEquals(Arrays.asList("MIT", "Apache-2.0", "ISC"),
                LicenseExpressions.split("(MIT OR Apache-2.0) AND ISC"));
        // an exception belongs to the license it applies to
        assertEquals(Arrays.asList("GPL-2.0-only WITH Classpath-exception-2.0"),
                LicenseExpressions.split("GPL-2.0-only WITH Classpath-exception-2.0"));
    }

    @Test
    public void testNothingIsALicense() {
        assertEquals(Collections.emptyList(), LicenseExpressions.split(null));
        assertEquals(Collections.emptyList(), LicenseExpressions.split(""));
        assertEquals(Collections.emptyList(), LicenseExpressions.split("   "));
        assertEquals(Collections.emptyList(), LicenseExpressions.split("NOASSERTION"));
        assertEquals(Collections.emptyList(), LicenseExpressions.split("(NONE)"));
    }

    /**
     * A value without a letter names no license. An empty YAML list ends up in the license field of
     * daleq.json, and used to be imported as a license called <code>--- []</code>.
     */
    @Test
    public void testAValueWithoutALetterIsNotALicense() {
        assertEquals(Collections.emptyList(), LicenseExpressions.split("(--- []\n)"));
        assertEquals(Collections.emptyList(), LicenseExpressions.split("[]"));
        assertEquals(Collections.emptyList(), LicenseExpressions.split("---"));
        assertFalse(LicenseExpressions.namesALicense("--- []"));
        assertTrue(LicenseExpressions.namesALicense("MIT"));
    }

    /**
     * The comma of "The Apache License, Version 2.0" reaches sbomble written as an operator. The version
     * belongs to the license before it, it is not a license of its own -- which is how "Version 2.0"
     * became the most used license of daleq.json.
     */
    @Test
    public void testAVersionBelongsToTheLicenseBeforeIt() {
        assertEquals(Arrays.asList("The Apache License, Version 2.0"),
                LicenseExpressions.split("(The Apache License OR  Version 2.0)"));
        assertEquals(Arrays.asList("Apache License, Version 2.0"),
                LicenseExpressions.split("(Apache License OR  Version 2.0)"));
        // a real disjunction of two licenses, the second of which carries its version this way
        assertEquals(Arrays.asList("GNU Lesser General Public License", "Apache License, Version 2.0"),
                LicenseExpressions.split(
                        "(GNU Lesser General Public License OR Apache License OR  Version 2.0)"));
        // on its own, a version names no license at all
        assertEquals(Collections.emptyList(), LicenseExpressions.split("(Version 2.0)"));
        assertEquals(Collections.emptyList(), LicenseExpressions.split("v2"));
    }

    /**
     * The SPDX grammar writes its operators in upper case, so a lower case "or" is part of a name. An
     * expression that is written in lower case throughout is still read as one.
     */
    @Test
    public void testOnlyTheOperatorsOfTheGrammarSeparateLicenses() {
        assertEquals(Arrays.asList("BSD 3-Clause \"New\" or \"Revised\" License (BSD-3-Clause)"),
                LicenseExpressions.split("(BSD 3-Clause \"New\" or \"Revised\" License (BSD-3-Clause))"));
        // an expression written in lower case throughout conforms -- SPDX 3.0.1 matches the operators
        // case sensitively but admits the lower case spelling -- so it is read by the reference
        // implementation, which answers with the identifiers of the license list rather than with the
        // spelling of the document
        assertEquals(Arrays.asList("MIT", "Apache-2.0"), LicenseExpressions.split("mit or apache-2.0"));
        assertEquals(Arrays.asList("MIT", "Apache-2.0"), LicenseExpressions.split("MIT or Apache-2.0"));
        assertEquals("MIT", LicenseDictionary.shortName("mit"));
    }

    // ---------------------------------------------------------------- the short name of a license

    /**
     * A deprecated identifier does not say which of the licenses it was split into is meant, so reading
     * GPL-2.0 as GPL-2.0-only is incorrect. It may also map to
     * GPL-2.0-or-later.
     */
    @Test
    public void testADeprecatedIdentifierIsNotReadAsOnly() {
        assertEquals("GPL-2.0", LicenseDictionary.shortName("GPL-2.0"));
        assertEquals("LGPL-2.1", LicenseDictionary.shortName("LGPL-2.1"));
        assertEquals("AGPL-3.0", LicenseDictionary.shortName("AGPL-3.0"));
        assertEquals("GPL-2.0-only", LicenseDictionary.shortName("GPL-2.0-only"));
        assertEquals("GPL-2.0-or-later", LicenseDictionary.shortName("GPL-2.0-or-later"));
    }

    /** A license.id that is not on the SPDX license list should be reported */
    @Test
    @Disabled("the field is not checked, and a repair would have to be reported as provenance")
    public void testAnInvalidLicenseId() {
    }

    /**  LicenseRef-s whose extracted names valid license ID's. */
    @Test
    @Disabled("LicenseRef-name where name is a valid id. tool invents LicenseRef's")
    public void testSeveralRefsForOneLicense() {
        
    }



    @Test
    public void testTheSpellingsOfALicenseShareAShortName() {
        assertEquals("Apache-2.0", LicenseDictionary.shortName("Apache-2.0"));
        assertEquals("Apache-2.0", LicenseDictionary.shortName("Apache 2.0"));
        assertEquals("Apache-2.0", LicenseDictionary.shortName("Apache License, Version 2.0"));
        assertEquals("Apache-2.0", LicenseDictionary.shortName("Apache License Version 2.0"));
    }

    /** A name that says which version it means with a "v" is that version. */
    @Test
    public void testTheVersionOfALicenseIsReadWithOrWithoutTheV() {
        assertEquals("EPL-2.0", LicenseDictionary.shortName("Eclipse Public License v2.0"));
        assertEquals("EPL-2.0", LicenseDictionary.shortName("Eclipse Public License - v 2.0"));
        assertEquals("EPL-2.0", LicenseDictionary.shortName("Eclipse Public License 2.0"));
        assertEquals("EPL-2.0", LicenseDictionary.shortName("EPL-2.0"));
    }

    /** A long name often carries its SPDX id in parentheses, and that is what it is. */
    @Test
    public void testANameThatCarriesItsSpdxId() {
        assertEquals("BSD-3-Clause",
                LicenseDictionary.shortName("BSD 3-Clause \"New\" or \"Revised\" License (BSD-3-Clause)"));
        assertEquals("MIT", LicenseDictionary.shortName("The MIT License (MIT)"));
    }

    /** "The BSD License" is the BSD License. */
    @Test
    public void testALeadingArticleIsNotPartOfTheName() {
        assertEquals("BSD-3-Clause", LicenseDictionary.shortName("The BSD License"));
        assertEquals("Apache-2.0", LicenseDictionary.shortName("The Apache License, Version 2.0"));
        assertEquals("MIT", LicenseDictionary.shortName("The MIT License"));
    }

    /** A license the dictionary does not know keeps the name it is written under, cleaned up. */
    @Test
    public void testAnUnknownLicenseKeepsItsName() {
        assertEquals("Unicode/ICU License", LicenseDictionary.shortName("Unicode/ICU License"));
        assertEquals("Unicode/ICU License", LicenseDictionary.shortName("(Unicode/ICU License)"));
        assertEquals("Weird Corp Community License",
                LicenseDictionary.shortName("Weird Corp Community License"));
        assertEquals("LicenseRef-sbomble-custom", LicenseDictionary.shortName("LicenseRef-sbomble-custom"));
    }

    /**
     * Two licenses must not share a key: the dictionary reads a name in a normalised form, and if two
     * different licenses normalise to the same thing, one of them would silently become the other.
     */
    @Test
    public void testNoTwoLicensesShareAKeyInTheDictionary() {
        Map<String,String> shortNames = new HashMap<>();
        for (Map.Entry<String,String> alias : LicenseDictionary.aliases().entrySet()) {
            String clash = shortNames.put(alias.getKey(), alias.getValue());
            assertTrue(clash == null || clash.equals(alias.getValue()),
                    "the dictionary reads " + alias.getKey() + " as both " + clash + " and "
                            + alias.getValue());
        }
    }

    // ---------------------------------------------------------------- the documents

    /**
     * The licenses of daleq.json. Its license fields are the reason for the rules above: the document has
     * seven licenses, and reading its names as expressions used to report fourteen, half of them pieces of
     * a name.
     */
    @Test
    public void testTheLicensesOfDaleq() throws Exception {
        DomainModel model = TestResources.model(TestResources.DALEQ_CYCLONEDX_JSON);
        assertEquals(new TreeSet<>(Arrays.asList("Apache-2.0", "BSD-3-Clause", "EPL-2.0",
                        "GNU Lesser General Public License", "MIT", "MirOS", "Unicode/ICU License")),
                new TreeSet<>(model.getLicenses().keySet()));
        // the pieces the names used to fall apart into
        for (String piece : Arrays.asList("Version 2.0", "--- []", "The Apache License", "Apache License",
                                          "The BSD License", "BSD 3-Clause \"New\"", "\"Revised\" License",
                                          "Eclipse Public License v2.0")) {
            assertFalse(model.getLicenses().containsKey(piece), piece + " is not a license");
        }
        // and the components that were spread over those pieces are on the license they name
        assertEquals(15, model.getLicense("Apache-2.0").getComponents().size());
        assertEquals(6, model.getLicense("BSD-3-Clause").getComponents().size());
        assertEquals(6, model.getLicense("EPL-2.0").getComponents().size());
    }

    /** Whatever a document writes into its license fields, what is imported names a license. */
    @Test
    public void testEveryLicenseOfEveryDocumentNamesALicense() throws Exception {
        for (String document : TestResources.ALL) {
            DomainModel model = TestResources.model(document);
            for (License license : model.getLicenses().values()) {
                String id = license.getId();
                String where = id + " (" + document + ")";
                assertTrue(LicenseExpressions.namesALicense(id), where + " names no license");
                assertFalse(id.matches("(?i)(v|ver|version)\\.?\\s*\\d[\\d.]*"), where + " is a version");
                assertFalse(id.contains(" OR ") || id.contains(" AND "),
                        where + " is an expression that was not split");
                assertFalse(id.contains("\""), where + " is a piece of a quoted name");
                assertFalse(id.startsWith("(") || id.endsWith(")"), where + " is not unwrapped");
                assertFalse(id.trim().length() != id.length(), where + " is not trimmed");
            }
        }
    }

    /**
     * The same rules apply when a document names a license with a license object rather than with an
     * expression: an entry that names no license is not imported, unless it carries a url, which
     * identifies a license even where the name does not.
     */
    @Test
    public void testALicenseObjectThatNamesNoLicense() throws Exception {
        DomainModel model = parse("{\"license\": {\"name\": \"--- []\"}}, {\"license\": {\"id\": \"MIT\"}}");
        assertEquals(new TreeSet<>(Arrays.asList("MIT")), new TreeSet<>(model.getLicenses().keySet()));

        DomainModel noAssertion = parse("{\"license\": {\"name\": \"NOASSERTION\"}}");
        assertEquals(0, noAssertion.getLicenses().size());

        DomainModel withUrl = parse(
                "{\"license\": {\"name\": \"--- []\", \"url\": \"https://example.org/legal\"}}");
        assertEquals(1, withUrl.getLicenses().size());
        String id = withUrl.getLicenses().keySet().iterator().next();
        assertTrue(id.startsWith("pseudoid:license:"), "the license is known by its url, not by " + id);
        assertEquals("https://example.org/legal", withUrl.getLicense(id).getStringProperty("url"));
    }

    /**
     * syft writes the url a license is published under into license.name, where a name is expected. The seeAlso of the SPDX license list says which license each one is,
     * so the license is recovered rather than kept under its url.
     */
    @Test
    public void testAUrlInTheLicenseNameNamesTheLicenseItPublishes() throws Exception {
        DomainModel apache = parse(
                "{\"license\": {\"name\": \"http://www.apache.org/licenses/LICENSE-2.0.txt\"}}");
        assertEquals(new TreeSet<>(Arrays.asList("Apache-2.0")),
                new TreeSet<>(apache.getLicenses().keySet()));

        DomainModel eclipse = parse(
                "{\"license\": {\"name\": \"http://www.eclipse.org/legal/epl-v10.html\"}}");
        assertEquals(new TreeSet<>(Arrays.asList("EPL-1.0")),
                new TreeSet<>(eclipse.getLicenses().keySet()));
    }

    /** A CycloneDX document with one component that carries the given license entries. */
    private DomainModel parse(String licenses) throws Exception {
        String document = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,"
                + "\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"demo\","
                + "\"version\":\"1.0\",\"purl\":\"pkg:maven/test/demo@1.0\"}},"
                + "\"components\":[{\"type\":\"library\",\"name\":\"library\",\"version\":\"1.0\","
                + "\"purl\":\"pkg:maven/test/library@1.0\",\"licenses\":[" + licenses + "]}]}";
        DomainModel model = new DomainModel();
        new SBOMParser().parse(document.getBytes(java.nio.charset.StandardCharsets.UTF_8), "inline.json",
                model);
        return model;
    }

    /**
     * The license field of the document is not kept as a property of the component: it is what the
     * licenses relationship was read from, and what is known about a license belongs to the license node.
     * The whole corpus is checked, a component must carry no license field of either format.
     */
    @Test
    public void testTheLicenseFieldIsNotAComponentProperty() throws Exception {
        for (String document : TestResources.ALL) {
            DomainModel model = TestResources.model(document);
            List<io.sbomble.model.Component> components = new java.util.ArrayList<>();
            components.addAll(model.getComponents().values());
            components.addAll(model.getDuplicatedComponents());
            for (io.sbomble.model.Component component : components) {
                for (String field : new String[] {"licenseExpression", "licenses", "licenseConcluded",
                        "licenseDeclared"}) {
                    assertNull(component.getProperty(field),
                            document + ": " + component.getId() + " keeps the license field " + field);
                }
            }
        }
    }
}
