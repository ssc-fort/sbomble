/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Ids;
import io.sbomble.model.LicenseDictionary;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the rules that assign ids to the nodes of the domain model.
 *
 * @author jens dietrich
 */
public class IdsTest {

    @Test
    public void testPurlIsPreferred() {
        assertEquals("pkg:npm/lodash@4.17.15",
                Ids.componentId("pkg:npm/lodash@4.17.15", "cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*",
                        "lodash", "4.17.15"));
    }

    @Test
    public void testCpeIsUsedIfThereIsNoPurl() {
        assertEquals("cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*",
                Ids.componentId(null, "cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*", "lodash", "4.17.15"));
    }

    @Test
    public void testPseudoIdIsGeneratedIfThereIsNoStandardId() {
        String id = Ids.componentId(null, null, "lodash", "4.17.15");
        assertEquals("pseudoid:component:lodash@4.17.15", id);
        assertTrue(Ids.isPseudoId(id));
    }

    @Test
    public void testPseudoIdWithoutAName() {
        String id = Ids.componentId(null, null, null, null);
        assertTrue(Ids.isPseudoId(id));
        assertTrue(id.startsWith("pseudoid:component:"));
    }

    @Test
    public void testCveIsPreferredOverAnAdvisoryId() {
        assertEquals("CVE-2021-44228",
                Ids.vulnerabilityId("GHSA-jfh8-c2jp-5v3q", Arrays.asList("CVE-2021-44228")));
        assertEquals("CVE-2021-44228",
                Ids.vulnerabilityId("CVE-2021-44228", Arrays.asList("GHSA-jfh8-c2jp-5v3q")));
    }

    @Test
    public void testAdvisoryIdIsUsedIfThereIsNoCve() {
        assertEquals("GHSA-p6mc-m468-83gg",
                Ids.vulnerabilityId("GHSA-p6mc-m468-83gg", Collections.<String>emptyList()));
        assertEquals("GHSA-p6mc-m468-83gg",
                Ids.vulnerabilityId("internal-1234", Arrays.asList("GHSA-p6mc-m468-83gg")));
    }

    @Test
    public void testVulnerabilityWithoutAnyKnownId() {
        assertEquals("internal-1234", Ids.vulnerabilityId("internal-1234", null));
        assertTrue(Ids.isPseudoId(Ids.vulnerabilityId(null, null)));
    }

    @Test
    public void testCveIsNormalised() {
        assertEquals("CVE-2021-44228", Ids.vulnerabilityId("cve-2021-44228", null));
        assertTrue(Ids.isCVE("CVE-2021-44228"));
        assertFalse(Ids.isCVE("GHSA-p6mc-m468-83gg"));
        assertTrue(Ids.isAdvisoryId("GHSA-p6mc-m468-83gg"));
    }

    /** The coordinates of a purl are used to resolve references that carry extra qualifiers. */
    @Test
    public void testPurlCoordinates() {
        assertEquals("pkg:maven/org.jsoup/jsoup@1.22.1",
                Ids.purlCoordinates("pkg:maven/org.jsoup/jsoup@1.22.1?type=jar"));
        assertEquals("pkg:maven/org.jsoup/jsoup@1.22.1",
                Ids.purlCoordinates("pkg:maven/org.jsoup/jsoup@1.22.1?package-id=pkg%3Amaven%2Fx&type=jar"));
        assertEquals("pkg:npm/foo@1.0", Ids.purlCoordinates("pkg:npm/foo@1.0#src/lib"));
        assertEquals("pkg:npm/foo@1.0", Ids.purlCoordinates("pkg:npm/foo@1.0"));
        // not a purl
        assertNull(Ids.purlCoordinates("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"));
        assertNull(Ids.purlCoordinates("SPDXRef-Package-1"));
        assertNull(Ids.purlCoordinates(null));
    }

    @Test
    public void testLicenseIdsAreShortNames() {
        assertEquals("MIT", Ids.licenseId("MIT", null, null));
        assertEquals("MIT", Ids.licenseId(null, "MIT License", null));
        assertEquals("Apache-2.0", Ids.licenseId(null, "Apache License 2.0", null));
        assertEquals("Apache-2.0", Ids.licenseId(null, "Apache License, Version 2.0", null));
        assertEquals("Apache-2.0", Ids.licenseId("Apache-2.0", "whatever", null));
    }

    @Test
    public void testUnknownLicenseNamesAreUsedAsIs() {
        assertEquals("Sbomble Custom License", Ids.licenseId(null, "Sbomble Custom License", null));
        assertFalse(LicenseDictionary.isKnown("Sbomble Custom License"));
        assertTrue(LicenseDictionary.isKnown("MIT"));
    }
}
