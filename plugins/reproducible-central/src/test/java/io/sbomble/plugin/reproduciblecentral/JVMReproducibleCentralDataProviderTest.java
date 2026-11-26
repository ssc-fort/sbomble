/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.reproduciblecentral;

import io.sbomble.spi.Context;
import io.sbomble.spi.Document;
import io.sbomble.spi.ServiceUnavailableException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests {@link JVMReproducibleCentralDataProvider} against a small index under
 * <code>src/test/resources/reproducible-central</code>, with the build record
 * <code>reproducible-central.properties</code> beside it -- the same resources the real plugin reads, in miniature.
 * No network is involved.
 *
 * <p>The fixtures: {@code com.example:widget:1.0.0} was reproduced, {@code com.example:widget:1.1.0+build.7} was
 * rebuilt but not reproduced, {@code com.example:widget-bom:1.0.0} is a pom-only artifact that was reproduced, and
 * {@code com.example.MixedCase:Gadget:2.0} (stored lower-cased) was not reproduced.</p>
 *
 * @author jens dietrich
 */
public class JVMReproducibleCentralDataProviderTest {

    private static JVMReproducibleCentralDataProvider provider;

    /** A context with no settings, a tmp working directory, and no document -- enough to initialise. */
    private static Context emptyContext() {
        return new Context() {
            @Override public Optional<String> setting(String key) { return Optional.empty(); }
            @Override public Optional<Document> document() { return Optional.empty(); }
            @Override public Path workingDirectory() { return Path.of(System.getProperty("java.io.tmpdir")); }
        };
    }

    /** A class loader that finds no resources at all: the plugin as built without running the script. */
    private static ClassLoader noResources() {
        return new ClassLoader(null) {
            @Override public URL getResource(String name) { return null; }
            @Override public java.io.InputStream getResourceAsStream(String name) { return null; }
        };
    }

    @BeforeAll
    static void initialiseTheProvider() throws ServiceUnavailableException {
        provider = new JVMReproducibleCentralDataProvider();
        provider.init(emptyContext());
    }

    // ------------------------------------------------------------------------------------------------------------
    // rebuilt artifacts
    // ------------------------------------------------------------------------------------------------------------

    @Test
    public void testAReproducedArtifact() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/com.example/widget@1.0.0");
        assertEquals(Boolean.TRUE, data.get("attempted"));
        assertEquals(Boolean.TRUE, data.get("succeeded"));
        assertEquals("widget-1.0.0.jar", data.get("file"));
        assertEquals("a".repeat(128), data.get("sha512"));
        assertEquals("content/com/example/widget-parent-1.0.0.buildcompare", data.get("record"));
        assertEquals("content/com/example/widget-parent-1.0.0.buildinfo", data.get("buildinfo"));
        assertFalse(data.containsKey("note"));
    }

    @Test
    public void testARebuildThatDidNotReproduceTheArtifact() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/com.example/widget@1.1.0%2Bbuild.7");
        assertEquals(Boolean.TRUE, data.get("attempted"));
        assertEquals(Boolean.FALSE, data.get("succeeded"));
        assertEquals("widget-1.1.0+build.7.jar", data.get("file"));
        assertEquals("b".repeat(128), data.get("sha512"));
    }

    @Test
    public void testAPomOnlyArtifactReportsItsPom() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/com.example/widget-bom@1.0.0?type=pom");
        assertEquals(Boolean.TRUE, data.get("succeeded"));
        assertEquals("widget-bom-1.0.0.pom", data.get("file"));
    }

    @Test
    public void testCoordinatesAreMatchedExactlyThoughFilesAreStoredLowerCased() throws Exception {
        assertEquals(Boolean.TRUE, provider.data("pkg:maven/com.example.MixedCase/Gadget@2.0").get("attempted"));
        // the same file is read, but the key is case-sensitive, as Maven coordinates are
        assertEquals(Boolean.FALSE, provider.data("pkg:maven/com.example.mixedcase/gadget@2.0").get("attempted"));
    }

    @Test
    public void testTheAnswerKeysAreInAStableOrder() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/com.example/widget@1.0.0");
        assertEquals(List.of("sbomble.source", "sbomble.source.url", "sbomble.source.version",
                "sbomble.source.published", "attempted", "succeeded", "file", "sha512", "record", "buildinfo"),
                List.copyOf(data.keySet()));
    }

    // ------------------------------------------------------------------------------------------------------------
    // not rebuilt, or not looked up
    // ------------------------------------------------------------------------------------------------------------

    @Test
    public void testAVersionThatWasNotRebuilt() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/com.example/widget@9.9.9");
        assertEquals(Boolean.FALSE, data.get("attempted"));
        assertFalse(data.containsKey("succeeded"));
        assertFalse(data.containsKey("note"));
    }

    @Test
    public void testAnArtifactThatWasNeverRebuilt() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/org.unknown/nothing@1.0");
        assertEquals(Boolean.FALSE, data.get("attempted"));
        assertFalse(data.containsKey("succeeded"));
    }

    @Test
    public void testAnotherPurlTypeIsNotLookedUp() throws Exception {
        Map<String, Object> data = provider.data("pkg:npm/left-pad@1.3.0");
        assertEquals(Boolean.FALSE, data.get("attempted"));
        assertFalse(data.containsKey("succeeded"));
        assertTrue(((String) data.get("note")).contains("'npm'"));
    }

    @Test
    public void testAVersionlessPurlIsNotLookedUp() throws Exception {
        Map<String, Object> data = provider.data("pkg:maven/com.example/widget");
        assertEquals(Boolean.FALSE, data.get("attempted"));
        assertTrue(((String) data.get("note")).contains("no version"));
    }

    @Test
    public void testAnEmptyIdIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> provider.data("  "));
        assertThrows(IllegalArgumentException.class, () -> provider.data(null));
    }

    // ------------------------------------------------------------------------------------------------------------
    // source meta
    // ------------------------------------------------------------------------------------------------------------

    @Test
    public void testEveryAnswerSaysWhereItCameFrom() throws Exception {
        for (String id : List.of("pkg:maven/com.example/widget@1.0.0", "pkg:maven/x/y@1", "pkg:npm/x@1")) {
            Map<String, Object> data = provider.data(id);
            assertEquals("LOCAL REPRODUCIBLE CENTRAL DB", data.get("sbomble.source"));
            assertEquals("https://github.com/jvm-repo-rebuild/reproducible-central", data.get("sbomble.source.url"));
            assertEquals("0123456789abcdef0123456789abcdef01234567", data.get("sbomble.source.version"));
            assertEquals("2026-11-02T08:36:58+00:00", data.get("sbomble.source.published"));
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // service lifecycle
    // ------------------------------------------------------------------------------------------------------------

    @Test
    public void testAPluginBuiltWithoutTheIndexRefusesToStart() {
        JVMReproducibleCentralDataProvider unbuilt = new JVMReproducibleCentralDataProvider();
        unbuilt.useResourceLoader(noResources());
        ServiceUnavailableException e = assertThrows(ServiceUnavailableException.class,
                () -> unbuilt.init(emptyContext()));
        assertTrue(e.getMessage().contains("fetch-data.py"));
    }

    @Test
    public void testAnUninitialisedProviderIsUnavailable() {
        JVMReproducibleCentralDataProvider uninitialised = new JVMReproducibleCentralDataProvider();
        assertThrows(ServiceUnavailableException.class, uninitialised::available);
        assertThrows(ServiceUnavailableException.class,
                () -> uninitialised.data("pkg:maven/com.example/widget@1.0.0"));
    }

    @Test
    public void testIdentity() {
        assertEquals("reproducible-central", provider.id());
        assertFalse(provider.name().isBlank());
        assertTrue(provider.about().contains("https://github.com/jvm-repo-rebuild/reproducible-central"));
    }
}
