/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the part of {@link LicenseDictionary} that reads the SPDX license list. The spelling rules
 * are tested in LicensesTest.
 *
 * <p>Three of these read the list themselves and assert something of every license on it, rather than
 * of a few named ones. The list is data: it is regenerated when the version of java-spdx-library
 * changes, and an assertion about one id would not notice that it had.</p>
 *
 * @author jens dietrich
 */
public class LicenseDictionaryTest {

    /** One license of the list, as the resource states it. */
    private static final class Listed {

        private final String id;
        private final boolean deprecated;
        private final String name;

        private Listed(String id, boolean deprecated, String name) {
            this.id = id;
            this.deprecated = deprecated;
            this.name = name;
        }
    }

    private static final List<Listed> LICENSES = read();

    /**
     * The list is on the class path and was read. Without this the dictionary falls back to the
     * spellings written out in its own table, logs the failure and goes on answering, so every other
     * test here would still pass.
     */
    @Test
    public void testTheLicenseListIsRead() {
        assertFalse(LICENSES.isEmpty(), LicenseDictionary.SPDX_LICENSES + " holds no license");
        for (String id : new String[] {"MIT", "Apache-2.0", "GPL-2.0-only", "EPL-1.0", "EUPL-1.2"}) {
            assertTrue(LicenseDictionary.isListed(id), id + " is on the SPDX license list");
        }
        // a spelling that is read as a listed license is not itself an id
        assertTrue(LicenseDictionary.isListed("MPL-1.1"));
        assertFalse(LicenseDictionary.isListed("MPL 1.1"));
        assertFalse(LicenseDictionary.isListed("Sbomble Custom License"));
    }

    /**
     * A license the list publishes is read as itself, and not as a spelling of another license. PSF-2.0
     * was read as Python-2.0 until 2026-10-29, and they are two licenses: "Python Software Foundation
     * License 2.0" and "Python License 2.0". Only a deprecated id is read as another license.
     */
    @Test
    public void testALicenseOfTheListIsNotReadAsAnother() {
        for (Listed license : LICENSES) {
            if (license.deprecated) {
                continue;
            }
            String read = LicenseDictionary.shortName(license.id);
            assertTrue(license.id.equalsIgnoreCase(read), "the list publishes " + license.id + " \""
                    + license.name + "\" as a license of its own, and it is read as " + read);
        }
    }

    /**
     * A deprecated id is read as the license that replaced it where the list says which that is, and as
     * written where it does not. The list states no replacement; it states a name, and an id deprecated
     * by splitting a license in two carries the name of the half it means.
     */
    @Test
    public void testADeprecatedIdIsReadAsTheLicenseOfTheSameName() {
        Map<String,List<String>> byName = new LinkedHashMap<>();
        for (Listed license : LICENSES) {
            if (!license.deprecated) {
                byName.computeIfAbsent(license.name, name -> new ArrayList<>()).add(license.id);
            }
        }
        for (Listed license : LICENSES) {
            if (!license.deprecated) {
                continue;
            }
            List<String> sameName = byName.get(license.name);
            String read = LicenseDictionary.shortName(license.id);
            if (sameName != null && sameName.size() == 1) {
                assertEquals(sameName.get(0), read, license.id + " is named \"" + license.name
                        + "\", which is the name of " + sameName.get(0));
            } else {
                assertEquals(license.id, read, license.id + " does not say which license replaced it");
            }
        }
    }

    /**
     * Whatever a listed id is read as is a license of the list as well, and where it is read as another
     * license that one is not deprecated. An id read as written stays deprecated if that is what it is:
     * AGPL-1.0 is deprecated and says nothing about what replaced it.
     */
    @Test
    public void testAListedIdIsReadAsALicenseOfTheList() {
        for (Listed license : LICENSES) {
            String read = LicenseDictionary.shortName(license.id);
            assertTrue(LicenseDictionary.isListed(read),
                    license.id + " is read as " + read + ", which is on the list");
            if (!read.equalsIgnoreCase(license.id)) {
                assertFalse(LicenseDictionary.isDeprecated(read),
                        license.id + " is read as " + read + ", which is not deprecated");
            }
        }
    }

    /**
     * A LicenseRef- is read as the license its name spells, where it spells one. A reference to a
     * license the document defines itself is kept, and so is one whose name only says which family a
     * license belongs to.
     */
    @Test
    public void testAReferenceIsReadAsTheLicenseItNames() {
        assertEquals("Apache-2.0", LicenseDictionary.shortName("LicenseRef-Apache-2.0"));
        assertEquals("Apache-2.0", LicenseDictionary.shortName("LicenseRef-Apache-License--Version-2.0"));
        assertEquals("MIT", LicenseDictionary.shortName("DocumentRef-spdx-tool:LicenseRef-MIT-License"));

        assertEquals("LicenseRef-scancode-public-domain",
                LicenseDictionary.shortName("LicenseRef-scancode-public-domain"));
        assertEquals("LicenseRef-Modified-BSD", LicenseDictionary.shortName("LicenseRef-Modified-BSD"));
        // BSD names the family and not one of BSD-2-Clause, BSD-3-Clause and the rest
        assertEquals("LicenseRef-BSD", LicenseDictionary.shortName("LicenseRef-BSD"));
        // NOASSERTION is in the dictionary's table, but it is not a license on the list
        assertEquals("LicenseRef-NOASSERTION", LicenseDictionary.shortName("LicenseRef-NOASSERTION"));
    }

    /** The licenses of {@link LicenseDictionary#SPDX_LICENSES}, read as the dictionary reads them. */
    private static List<Listed> read() {
        List<Listed> licenses = new ArrayList<>();
        try (InputStream in = LicenseDictionary.class.getResourceAsStream(
                LicenseDictionary.SPDX_LICENSES)) {
            assertNotNull(in, LicenseDictionary.SPDX_LICENSES + " is not on the class path");
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] columns = line.split("\t", -1);
                licenses.add(new Listed(columns[0], "true".equals(columns[1]), columns[2]));
            }
        } catch (IOException x) {
            throw new IllegalStateException(LicenseDictionary.SPDX_LICENSES + " could not be read", x);
        }
        return licenses;
    }
}
