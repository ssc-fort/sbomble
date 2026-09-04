/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi.sbom;

import io.sbomble.Indexer;
import io.sbomble.TestResources;
import io.sbomble.model.CurrentSbom;
import io.sbomble.model.DomainModel;
import io.sbomble.spi.ComponentDataProvider;
import io.sbomble.spi.DataProvider;
import io.sbomble.spi.LicenseDataProvider;
import io.sbomble.spi.Services;
import io.sbomble.spi.VulnerabilityDataProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the data providers that answer from the SBOM document that is loaded: that they are found by
 * the service loader, that they answer with what the document records, and that they say they do not know
 * a node the document does not have.
 *
 * @author jens dietrich
 */
public class SbomDataProviderTest {

    private static final String COMMONS_LANG3 = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";

    @BeforeEach
    public void loadSbom() throws Exception {
        DomainModel model = TestResources.model(TestResources.DUPLICATES_CYCLONEDX_JSON);
        CurrentSbom.set(new Indexer().index(model));
    }

    @AfterEach
    public void clear() {
        CurrentSbom.set(null);
    }

    /** The providers are registered in META-INF/services, so the service loader finds them. */
    @Test
    public void testProvidersAreLoaded() {
        assertTrue(contains(Services.componentDataProviders(), SbomComponentDataProvider.class));
        assertTrue(contains(Services.licenseDataProviders(), SbomLicenseDataProvider.class));
        assertTrue(contains(Services.vulnerabilityDataProviders(), SbomVulnerabilityDataProvider.class));
    }

    private boolean contains(Iterable<? extends DataProvider> providers, Class<?> type) {
        for (DataProvider provider : providers) {
            if (type.isInstance(provider)) {
                return true;
            }
        }
        return false;
    }

    /**
     * All three report the same id and name: they are one provider to a client, and a response is about
     * one node, so only one of them is ever in it.
     */
    @Test
    public void testTheyAreOneProvider() {
        DataProvider[] providers = { new SbomComponentDataProvider(), new SbomLicenseDataProvider(),
                new SbomVulnerabilityDataProvider() };
        for (DataProvider provider : providers) {
            assertEquals("sbom", provider.id());
            assertEquals("SBOM", provider.name());
            assertEquals(providers[0].about(), provider.about());
        }
    }

    /** A component is answered with the properties the document records for it. */
    @Test
    public void testComponentProperties() {
        Map<String,Object> data = new SbomComponentDataProvider().data(COMMONS_LANG3);
        assertEquals("commons-lang3", data.get("name"));
        assertEquals("3.12.0", data.get("version"));
        // what the model represents as a relationship is not a property of the component
        assertTrue(data.get("licenses") == null, "a license is a node, not a property of a component");
    }

    /** A license is answered by its short name, the id the license API uses. */
    @Test
    public void testLicenseProperties() {
        Map<String,Object> data = new SbomLicenseDataProvider().data("Apache-2.0");
        assertNotNull(data);
        assertEquals("Apache-2.0", data.get("id"));
    }

    /** An id the document does not have is not an error of the provider, it is a node it does not know. */
    @Test
    public void testUnknownIdIsRejected() {
        ComponentDataProvider provider = new SbomComponentDataProvider();
        assertThrows(IllegalArgumentException.class,
                () -> provider.data("pkg:maven/org.does.not/exist@1.0"));
    }

    @Test
    public void testEmptyIdIsRejected() {
        LicenseDataProvider provider = new SbomLicenseDataProvider();
        assertThrows(IllegalArgumentException.class, () -> provider.data(" "));
        assertThrows(IllegalArgumentException.class, () -> provider.data(null));
    }

    /** With no document loaded there is no node to answer about, and that is not a failure either. */
    @Test
    public void testNoSbomLoaded() {
        CurrentSbom.set(null);
        VulnerabilityDataProvider provider = new SbomVulnerabilityDataProvider();
        assertThrows(IllegalArgumentException.class, () -> provider.data("CVE-2021-44228"));
    }

    /** The providers need nothing but the document, so they are always available. */
    @Test
    public void testAlwaysAvailable() throws Exception {
        new SbomComponentDataProvider().available();
        new SbomLicenseDataProvider().available();
        new SbomVulnerabilityDataProvider().available();
    }
}
