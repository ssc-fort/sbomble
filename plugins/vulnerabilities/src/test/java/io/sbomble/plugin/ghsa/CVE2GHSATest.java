/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.ghsa;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests {@link CVE2GHSA}, the shared CVE&harr;GHSA association, against the index bundled under
 * <code>src/test/resources/{@value CVE2GHSA#INDEX_RESOURCE}</code>:
 *
 * <pre>
 *   CVE-1111-0001  GHSA-aaaa-bbbb-cccc
 *   CVE-1111-0002  GHSA-dddd-eeee-ffff  GHSA-gggg-hhhh-iiii
 *   CVE-1111-0003  GHSA-aaaa-bbbb-cccc
 * </pre>
 *
 * so the reverse index is GHSA-aaaa-bbbb-cccc &rarr; [CVE-1111-0001, CVE-1111-0003], and both
 * GHSA-dddd-eeee-ffff and GHSA-gggg-hhhh-iiii &rarr; [CVE-1111-0002].
 *
 * @author jens dietrich
 */
public class CVE2GHSATest {

    private static CVE2GHSA load() throws Exception {
        return CVE2GHSA.load(CVE2GHSATest.class.getClassLoader());
    }

    // ------------------------------------------------------------------------------------------------
    // the forward direction: the GHSA ids that alias a CVE
    // ------------------------------------------------------------------------------------------------

    @Test
    public void testForwardLookupReturnsTheGhsaIdsThatAliasACve() throws Exception {
        CVE2GHSA index = load();
        assertEquals(List.of("GHSA-aaaa-bbbb-cccc"), index.ghsaIdsForCve("CVE-1111-0001"));
        assertEquals(List.of("GHSA-dddd-eeee-ffff", "GHSA-gggg-hhhh-iiii"),
                index.ghsaIdsForCve("CVE-1111-0002"));
    }

    @Test
    public void testForwardLookupIsCaseInsensitive() throws Exception {
        assertEquals(List.of("GHSA-aaaa-bbbb-cccc"), load().ghsaIdsForCve("cve-1111-0001"));
    }

    @Test
    public void testForwardLookupOfAnUnknownCveIsEmpty() throws Exception {
        assertTrue(load().ghsaIdsForCve("CVE-9999-9999").isEmpty());
    }

    // ------------------------------------------------------------------------------------------------
    // the reverse direction: the CVE ids a GHSA advisory aliases (the index the KEV provider uses)
    // ------------------------------------------------------------------------------------------------

    @Test
    public void testReverseLookupReturnsTheCvesAGhsaAliases() throws Exception {
        CVE2GHSA index = load();
        // GHSA-aaaa-bbbb-cccc is named by two CVE lines, in that file order
        assertEquals(List.of("CVE-1111-0001", "CVE-1111-0003"),
                index.cveIdsForGhsa("GHSA-aaaa-bbbb-cccc"));
        assertEquals(List.of("CVE-1111-0002"), index.cveIdsForGhsa("GHSA-dddd-eeee-ffff"));
        assertEquals(List.of("CVE-1111-0002"), index.cveIdsForGhsa("GHSA-gggg-hhhh-iiii"));
    }

    @Test
    public void testReverseLookupIsCaseInsensitive() throws Exception {
        assertEquals(List.of("CVE-1111-0001", "CVE-1111-0003"),
                load().cveIdsForGhsa("ghsa-aaaa-bbbb-cccc"));
    }

    @Test
    public void testReverseLookupOfAnUnknownGhsaIsEmpty() throws Exception {
        assertTrue(load().cveIdsForGhsa("GHSA-zzzz-zzzz-zzzz").isEmpty());
    }

    // ------------------------------------------------------------------------------------------------
    // null-tolerance, counts, and an absent index
    // ------------------------------------------------------------------------------------------------

    @Test
    public void testNullIdsYieldEmptyLists() throws Exception {
        CVE2GHSA index = load();
        assertTrue(index.ghsaIdsForCve(null).isEmpty());
        assertTrue(index.cveIdsForGhsa(null).isEmpty());
    }

    @Test
    public void testTheLoadedIndexIsNotEmptyAndCountsItsCves() throws Exception {
        CVE2GHSA index = load();
        assertFalse(index.isEmpty());
        // CVE-1111-0001, CVE-1111-0002, CVE-1111-0003
        assertEquals(3, index.cveCount());
        assertTrue(index.anyGhsaId().isPresent());
    }

    @Test
    public void testAnAbsentIndexLoadsEmpty() throws Exception {
        // a class loader whose parent is the bootstrap loader cannot see this build's resources
        CVE2GHSA index = CVE2GHSA.load(new ClassLoader(null) {});
        assertTrue(index.isEmpty());
        assertEquals(0, index.cveCount());
        assertTrue(index.anyGhsaId().isEmpty());
        assertTrue(index.ghsaIdsForCve("CVE-1111-0001").isEmpty());
        assertTrue(index.cveIdsForGhsa("GHSA-aaaa-bbbb-cccc").isEmpty());
    }
}
