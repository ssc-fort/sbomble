/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.Indexer;
import io.sbomble.TestResources;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Index;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.LicenseDataProvider;
import io.sbomble.spi.VulnerabilityDataProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests for the data providers that answer from the SBOM document that is loaded: that they answer with
 * what the document records, that they answer about whichever document is loaded now, and that they say
 * they do not know a node the document does not have.
 *
 * <p>These are the services the server ships with, so they are given the model when they are built --
 * there is no global to set up and nothing to tear down, and a test can hand them whatever model it
 * wants. An extension is given {@link io.sbomble.spi.Context} instead and sees no model at all.</p>
 *
 * @author jens dietrich
 */
public class SbomDataProviderTest {

    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";

    /** What the server passes: the index of the document that is loaded, asked for when it is needed. */
    private Supplier<Index> loaded;

    @BeforeEach
    public void loadSbom() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        Index index = new Indexer().index(model);
        loaded = () -> index;
    }

    private static Supplier<Index> empty() {
        Index index = new Indexer().index(new DomainModel());
        return () -> index;
    }

    /**
     * All three report the same id and name: they are one provider to a client, and a response is about
     * one node, so only one of them is ever in it.
     */
    @Test
    public void testTheyAreOneProvider() {
        io.sbomble.spi.DataProvider[] providers = {
                new SbomComponentDataProvider(loaded), new SbomLicenseDataProvider(loaded),
                new SbomVulnerabilityDataProvider(loaded) };
        for (io.sbomble.spi.DataProvider provider : providers) {
            assertEquals("sbom", provider.id());
            assertEquals("SBOM", provider.name());
            assertEquals(providers[0].about(), provider.about());
        }
    }

    /**
     * A component is answered with the fields the document records for it and the relationships the
     * document puts it in.
     */
    @Test
    public void testComponentIsWhatTheDocumentSays() {
        Map<String,Object> data = new SbomComponentDataProvider(loaded).data(COMMONS_LANG3);
        assertEquals("commons-lang3", data.get("name"));
        assertEquals("3.12.0", data.get("version"));
        assertEquals("lib-a", data.get("bom-ref"));
        assertNotNull(data.get("licenses"));
        assertNotNull(data.get("dependencies"));
        assertEquals(Integer.valueOf(2), data.get("duplicateCount"));
    }

    /**
     * Nothing sbomble worked out for itself is answered: not the inverse of a relationship the document
     * only states in one direction, and not what it had to make up where the document said nothing.
     */
    @Test
    public void testNothingDerivedIsAnswered() {
        Map<String,Object> data = new SbomComponentDataProvider(loaded).data(COMMONS_LANG3);
        assertNull(data.get("dependents"), "who depends on a component is not in the document");
        assertNull(data.get("pseudoId"), "whether the id was generated says nothing about the component");
    }

    /** A license is answered by its short name, the id the license API uses. */
    @Test
    public void testLicenseIsWhatTheDocumentSays() {
        Map<String,Object> data = new SbomLicenseDataProvider(loaded).data("Apache-2.0");
        assertNotNull(data);
        assertNotNull(data.get("components"));
        // the id of the entry, as the document wrote it
        assertEquals("Apache-2.0", data.get("id"));
        // and not the same value under a name of ours, nor a name the document never gave it
        assertNull(data.get("spdxId"));
        assertNull(data.get("name"));
    }

    /**
     * A provider answers about the document that is loaded when it is asked, not the one that was loaded
     * when it was built. The server hands it the index of the model rather than the model itself for
     * exactly this reason: importing a document builds a new index.
     */
    @Test
    public void testItFollowsTheDocumentThatIsLoaded() throws Exception {
        Index[] current = { new Indexer().index(new DomainModel()) };
        ComponentDataProvider provider = new SbomComponentDataProvider(() -> current[0]);
        assertThrows(IllegalArgumentException.class, () -> provider.data(COMMONS_LANG3));
        current[0] = new Indexer().index(TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON));
        assertEquals("commons-lang3", provider.data(COMMONS_LANG3).get("name"));
    }

    /** An id the document does not have is not an error of the provider, it is a node it does not know. */
    @Test
    public void testUnknownIdIsRejected() {
        ComponentDataProvider provider = new SbomComponentDataProvider(loaded);
        assertThrows(IllegalArgumentException.class,
                () -> provider.data("pkg:maven/org.does.not/exist@1.0"));
    }

    @Test
    public void testEmptyIdIsRejected() {
        LicenseDataProvider provider = new SbomLicenseDataProvider(loaded);
        assertThrows(IllegalArgumentException.class, () -> provider.data(" "));
        assertThrows(IllegalArgumentException.class, () -> provider.data(null));
    }

    /** With no document loaded there is no node to answer about, and that is not a failure either. */
    @Test
    public void testNoSbomLoaded() {
        VulnerabilityDataProvider provider = new SbomVulnerabilityDataProvider(empty());
        assertThrows(IllegalArgumentException.class, () -> provider.data("CVE-2021-44228"));
    }

    /** The providers need nothing but the document, so they are always available. */
    @Test
    public void testAlwaysAvailable() throws Exception {
        new SbomComponentDataProvider(loaded).available();
        new SbomLicenseDataProvider(loaded).available();
        new SbomVulnerabilityDataProvider(loaded).available();
    }
}
