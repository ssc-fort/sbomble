/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.ecosystems;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.spi.Context;
import io.sbomble.spi.Document;
import io.sbomble.spi.ServiceUnavailableException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the parts of {@link EcosystemsComponentDataProvider} that do not use the network: how an id is
 * turned into a lookup, and how a recorded ecosyste.ms response is turned into the curated data model.
 *
 * <p>The responses are in <code>src/test/resources/fixtures</code>, recorded from the ecosyste.ms
 * packages API. Feeding them to the mapping methods directly keeps the tests deterministic and offline --
 * what is tested is the field extraction, which is where the data model is defined, not the API.</p>
 *
 * @author jens dietrich
 */
public class EcosystemsComponentDataProviderTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static EcosystemsComponentDataProvider provider;

    /** A provider initialised with no settings, so it uses the default base URL and the free tier. */
    @BeforeAll
    static void initialiseTheProvider() throws ServiceUnavailableException {
        provider = new EcosystemsComponentDataProvider();
        provider.init(new Context() {
            @Override public Optional<String> setting(String key) { return Optional.empty(); }
            @Override public Optional<Document> document() { return Optional.empty(); }
            @Override public Path workingDirectory() { return Path.of(System.getProperty("java.io.tmpdir")); }
        });
    }

    private static JsonNode fixture(String name) throws Exception {
        try (InputStream in = EcosystemsComponentDataProviderTest.class
                .getResourceAsStream("/fixtures/" + name)) {
            assertNotNull(in, "missing test fixture /fixtures/" + name);
            return JSON.readTree(in);
        }
    }

    // ------------------------------------------------------------------------------------------------
    // turning an id into a lookup
    // ------------------------------------------------------------------------------------------------

    @Test
    public void testAPurlIsLookedUpByItsCoordinates() {
        String url = provider.lookupUrl("pkg:npm/base62@3.0.0");
        assertTrue(url.startsWith(EcosystemsComponentDataProvider.DEFAULT_BASE_URL + "/packages/lookup?purl="),
                url);
        // the version is off, and the coordinates are encoded
        assertTrue(url.endsWith(encoded("pkg:npm/base62")), url);
    }

    @Test
    public void testARepositoryUrlIsLookedUpByRepository() {
        String url = provider.lookupUrl("https://github.com/base62/base62.js");
        assertTrue(url.contains("/packages/lookup?repository_url="), url);
        assertTrue(url.endsWith(encoded("https://github.com/base62/base62.js")), url);
    }

    @Test
    public void testAnIdThatIsNeitherHasNoLookup() {
        assertNull(provider.lookupUrl("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"),
                "a cpe is not something the packages API can be asked about");
        assertNull(provider.lookupUrl("just some text"));
    }

    @Test
    public void testTheVersionIsTakenOffThePurlForTheLookupButReadForTheVersionRequest() {
        assertEquals("pkg:npm/base62", EcosystemsComponentDataProvider.basePurl("pkg:npm/base62@3.0.0"));
        assertEquals("3.0.0", EcosystemsComponentDataProvider.purlVersion("pkg:npm/base62@3.0.0"));

        // a scoped npm name keeps its '@'; only the version '@' is a version
        assertEquals("pkg:npm/@babel/core",
                EcosystemsComponentDataProvider.basePurl("pkg:npm/@babel/core@7.0.0"));
        assertEquals("7.0.0", EcosystemsComponentDataProvider.purlVersion("pkg:npm/@babel/core@7.0.0"));

        // qualifiers and a subpath are not part of the coordinates or the version
        assertEquals("pkg:maven/com.google.guava/guava",
                EcosystemsComponentDataProvider.basePurl("pkg:maven/com.google.guava/guava@32.1.3?type=jar"));
        assertEquals("32.1.3",
                EcosystemsComponentDataProvider.purlVersion("pkg:maven/com.google.guava/guava@32.1.3?type=jar"));

        // no version named
        assertNull(EcosystemsComponentDataProvider.purlVersion("pkg:npm/base62"));
    }

    // ------------------------------------------------------------------------------------------------
    // the curated data model
    // ------------------------------------------------------------------------------------------------

    @Test
    public void testTheRecordIsPassedThroughUnderTheEcosystemsOwnKeyNames() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-single.json"));
        assertEquals(1, packages.size());
        Map<String, Object> data = provider.answer(packages);

        // the keys are the ones ecosyste.ms uses (snake_case), passed through, not renamed or dropped
        assertEquals("base62", data.get("name"));
        assertEquals("npm", data.get("ecosystem"));
        assertEquals("https://github.com/base62/base62.js", data.get("repository_url"));
        assertEquals("MIT", data.get("licenses"));
        assertEquals(List.of("MIT"), data.get("normalized_licenses"));
        assertEquals("2.0.2", data.get("latest_release_number"));
        assertEquals(54, ((Number) data.get("dependent_packages_count")).intValue());
        assertEquals("pkg:npm/base62", data.get("purl"));
    }

    @Test
    public void testTheBlacklistedKeysAreFilteredOutIncludingNestedOnes() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-single.json"));
        Map<String, Object> data = provider.answer(packages);

        // repo_metadata is KEPT -- the fork/issue/star/watcher metrics live in it
        Object repoMetadata = data.get("repo_metadata");
        assertTrue(repoMetadata instanceof Map, "repo_metadata is passed through, the metrics are in it");
        Map<?, ?> repo = (Map<?, ?>) repoMetadata;
        assertEquals(158, ((Number) repo.get("stargazers_count")).intValue());
        assertEquals(24, ((Number) repo.get("forks_count")).intValue());
        assertEquals(0, ((Number) repo.get("open_issues_count")).intValue());
        assertEquals(9, ((Number) repo.get("subscribers_count")).intValue());

        // but the two heavy nested keys are filtered out by the blacklist
        assertFalse(repo.containsKey("tags"), "repo_metadata.tags is blacklisted");
        assertFalse(repo.containsKey("scorecard"), "repo_metadata.scorecard is blacklisted");
    }

    @Test
    public void testTheRepositoryMetricsArePromotedToTopLevel() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-single.json"));
        Map<String, Object> data = provider.answer(packages);

        // the four metrics appear as flat top-level properties, so a UI that lists them can show them
        assertEquals(158, ((Number) data.get("stargazers_count")).intValue());
        assertEquals(24, ((Number) data.get("forks_count")).intValue());
        assertEquals(0, ((Number) data.get("open_issues_count")).intValue());
        assertEquals(9, ((Number) data.get("subscribers_count")).intValue());

        // and they are still present in repo_metadata too -- promoted, not moved
        assertEquals(158, ((Number) ((Map<?, ?>) data.get("repo_metadata")).get("stargazers_count")).intValue());
    }

    @Test
    public void testMaintainersArePassedThroughWhenThePackageHasThem() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-single.json"));
        Map<String, Object> data = provider.answer(packages);
        // npm has maintainers, so the real list is kept and no note is added
        assertTrue(data.get("maintainers") instanceof List);
        assertEquals(2, ((List<?>) data.get("maintainers")).size());
        assertFalse(data.containsKey(EcosystemsComponentDataProvider.MAINTAINERS_NOTE));
    }

    @Test
    public void testMavenMaintainersAreNotApplicableWithANote() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-maven.json"));
        Map<String, Object> data = provider.answer(packages);

        // Maven has no maintainer accounts: the empty field becomes "n/a" with an explanation beside it
        assertEquals(EcosystemsComponentDataProvider.MAINTAINERS_NOT_APPLICABLE, data.get("maintainers"));
        String note = String.valueOf(data.get(EcosystemsComponentDataProvider.MAINTAINERS_NOTE));
        assertTrue(note.toLowerCase().contains("maven"), "the note explains the Maven case: " + note);

        // the repo metrics are promoted to the top level for a Maven package too
        assertEquals(3641, ((Number) data.get("stargazers_count")).intValue());
        assertEquals(1755, ((Number) data.get("forks_count")).intValue());
        assertEquals(227, ((Number) data.get("open_issues_count")).intValue());
        assertEquals(111, ((Number) data.get("subscribers_count")).intValue());

        // and the blacklist still applies inside repo_metadata
        Map<?, ?> repo = (Map<?, ?>) data.get("repo_metadata");
        assertEquals(1755, ((Number) repo.get("forks_count")).intValue());
        assertFalse(repo.containsKey("tags"), "repo_metadata.tags is blacklisted for Maven too");
    }

    @Test
    public void testSeveralMatchesAreReturnedAsCandidates() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-multiple.json"));
        assertEquals(2, packages.size());
        Map<String, Object> data = provider.answer(packages);

        assertTrue(data.containsKey(EcosystemsComponentDataProvider.NOTE));
        assertTrue(String.valueOf(data.get(EcosystemsComponentDataProvider.NOTE)).contains("2"));
        Object candidates = data.get(EcosystemsComponentDataProvider.CANDIDATES);
        assertTrue(candidates instanceof List);
        assertEquals(2, ((List<?>) candidates).size());
        // the note and the candidates come first, so a reader meets the explanation before the list
        assertEquals(List.of(EcosystemsComponentDataProvider.NOTE, EcosystemsComponentDataProvider.CANDIDATES),
                List.copyOf(data.keySet()));
    }

    @Test
    public void testNoMatchIsReportedAsUnmatched() throws Exception {
        List<JsonNode> packages = EcosystemsComponentDataProvider.asList(fixture("packages-empty.json"));
        assertTrue(packages.isEmpty());
        Map<String, Object> data = provider.answer(packages);
        assertEquals(EcosystemsComponentDataProvider.UNMATCHED,
                data.get(EcosystemsComponentDataProvider.STATUS));
        assertEquals(List.of(EcosystemsComponentDataProvider.STATUS), List.copyOf(data.keySet()));
    }

    @Test
    public void testTheInMemoryApiCacheIsConfiguredAndUsable() {
        assertEquals(1_000L, EcosystemsComponentDataProvider.CACHE_MAX_SIZE);
        assertEquals(24L, EcosystemsComponentDataProvider.CACHE_TTL.toHours());

        // a round trip through the cache: what is put under an id comes back, a different id does not
        Map<String, Object> answer = Map.of("name", "base62");
        provider.apiCache.put("pkg:npm/base62", answer);
        assertEquals(answer, provider.apiCache.getIfPresent("pkg:npm/base62"));
        assertNull(provider.apiCache.getIfPresent("pkg:npm/other"));
        provider.apiCache.invalidate("pkg:npm/base62");
    }

    @Test
    public void testAMemoryCacheHitMarksTheAnswerAsCached() throws Exception {
        String id = "pkg:npm/base62";
        // a previously fetched API answer sitting in the cache, stored with cached=false
        Map<String, Object> stored = new java.util.LinkedHashMap<>();
        stored.put(EcosystemsComponentDataProvider.META_SOURCE, EcosystemsComponentDataProvider.SOURCE_API);
        stored.put(EcosystemsComponentDataProvider.META_SOURCE_CACHED, Boolean.FALSE);
        stored.put("name", "base62");
        provider.apiCache.put(id, stored);
        try {
            // the shared provider has no local database, so the query falls through to the in-memory cache
            Map<String, Object> served = provider.data(id);
            assertEquals(Boolean.TRUE, served.get(EcosystemsComponentDataProvider.META_SOURCE_CACHED),
                    "a memory-cache hit is marked cached=true");
            assertEquals("base62", served.get("name"));
            // the stored entry is untouched: the flag flipped on a copy, not on the cached object
            assertEquals(Boolean.FALSE, stored.get(EcosystemsComponentDataProvider.META_SOURCE_CACHED));
        } finally {
            provider.apiCache.invalidate(id);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testAFailedLookupIsReportedAsApiError() {
        // an error status: the status code and the error text are both reported
        Map<String, Object> withStatus = provider.apiError(503, "service unavailable");
        Map<String, Object> error = (Map<String, Object>) withStatus.get(EcosystemsComponentDataProvider.API_ERROR);
        assertNotNull(error);
        assertEquals(503, ((Number) error.get("statusCode")).intValue());
        assertEquals("service unavailable", error.get("message"));

        // no response at all: there is no status code, only the message
        Map<String, Object> noResponse = provider.apiError(0, "could not reach ecosyste.ms: timeout");
        Map<String, Object> errorNoStatus =
                (Map<String, Object>) noResponse.get(EcosystemsComponentDataProvider.API_ERROR);
        assertFalse(errorNoStatus.containsKey("statusCode"), "no status code when the API was not reached");
        assertEquals("could not reach ecosyste.ms: timeout", errorNoStatus.get("message"));
    }

    /**
     * An answer that is an api-error must NOT go into the in-memory cache: a transient failure should be
     * retried, not pinned for the life of a cache entry. This drives a real query through {@link
     * EcosystemsComponentDataProvider#data(String)} against an unreachable API (nothing listens on
     * localhost:1, so the request fails at once), then checks the cache was left empty.
     */
    @Test
    public void testAnApiErrorAnswerIsNotCached() throws Exception {
        EcosystemsComponentDataProvider failing = new EcosystemsComponentDataProvider();
        failing.init(new Context() {
            @Override public Optional<String> setting(String key) {
                // point the API at a port nothing listens on, so every lookup fails to connect
                return EcosystemsComponentDataProvider.SETTING_BASE_URL.equals(key)
                        ? Optional.of("http://localhost:1") : Optional.empty();
            }
            @Override public Optional<Document> document() { return Optional.empty(); }
            @Override public Path workingDirectory() { return Path.of(System.getProperty("java.io.tmpdir")); }
        });

        String id = "pkg:npm/base62";
        Map<String, Object> answer = failing.data(id);

        // the request could not be reached, so the answer is an api-error from the API source
        assertEquals(EcosystemsComponentDataProvider.SOURCE_API,
                answer.get(EcosystemsComponentDataProvider.META_SOURCE));
        assertTrue(answer.containsKey(EcosystemsComponentDataProvider.API_ERROR),
                "a failed request is reported as an api-error");
        // the point of the test: the failure was not cached
        assertNull(failing.apiCache.getIfPresent(id), "an api-error answer must not be cached");
    }

    @Test
    public void testThePolitePoolEmailIsAppendedOnlyWhenTheSystemPropertyIsSet() throws Exception {
        // the shared provider was initialised with no polite-pool property, so it changes nothing
        assertEquals("https://x/packages/lookup?purl=p",
                provider.withPolitePool("https://x/packages/lookup?purl=p"));

        String previous = System.getProperty(EcosystemsComponentDataProvider.POLITE_POOL_PROPERTY);
        System.setProperty(EcosystemsComponentDataProvider.POLITE_POOL_PROPERTY, "me@example.org");
        try {
            EcosystemsComponentDataProvider polite = new EcosystemsComponentDataProvider();
            polite.init(new Context() {
                @Override public Optional<String> setting(String key) { return Optional.empty(); }
                @Override public Optional<Document> document() { return Optional.empty(); }
                @Override public Path workingDirectory() { return Path.of(System.getProperty("java.io.tmpdir")); }
            });
            String mailto = EcosystemsComponentDataProvider.MAILTO_PARAM + "=" + encoded("me@example.org");
            // a url that already carries a query string joins the parameter with '&'
            assertEquals("https://x/packages/lookup?purl=p&" + mailto,
                    polite.withPolitePool("https://x/packages/lookup?purl=p"));
            // a url without a query string starts one with '?'
            assertEquals("https://x/registries/npmjs.org/packages/base62/versions/2.0.1?" + mailto,
                    polite.withPolitePool("https://x/registries/npmjs.org/packages/base62/versions/2.0.1"));
            // and its API answers report the polite pool
            assertEquals(EcosystemsComponentDataProvider.POOL_POLITE,
                    polite.withApiMeta(new java.util.LinkedHashMap<>(Map.of("x", "y")), "u")
                            .get(EcosystemsComponentDataProvider.META_SOURCE_API_POOL));
        } finally {
            if (previous == null) {
                System.clearProperty(EcosystemsComponentDataProvider.POLITE_POOL_PROPERTY);
            } else {
                System.setProperty(EcosystemsComponentDataProvider.POLITE_POOL_PROPERTY, previous);
            }
        }
    }

    @Test
    public void testTheVersionUrlIsBuiltFromTheVersionsLink() throws Exception {
        JsonNode pkg = EcosystemsComponentDataProvider.asList(fixture("packages-single.json")).get(0);
        assertEquals("https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/base62/versions/2.0.1",
                provider.versionUrl(pkg, "2.0.1"));
    }

    @Test
    public void testAVersionIsPassedThroughUnderTheEcosystemsOwnKeyNames() throws Exception {
        Map<String, Object> data = provider.curateVersion(fixture("version.json"));
        assertEquals("2.0.1", data.get("number"));
        assertEquals("2020-01-27T00:00:00.000Z", data.get("published_at"));
        assertEquals("MIT", data.get("licenses"));
        assertTrue(String.valueOf(data.get("integrity")).startsWith("sha512-"));
        assertEquals("https://registry.npmjs.org/base62/-/base62-2.0.1.tgz", data.get("download_url"));
        assertEquals("pkg:npm/base62@2.0.1", data.get("purl"));
    }

    private static String encoded(String value) {
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8);
    }
}
