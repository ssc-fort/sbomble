/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.ecosystems;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the local critical-packages cache path offline, against a tiny SQLite database built in memory
 * with the same schema and a couple of rows. No network and no bundled database are involved: what is
 * tested is the SQL and the mapping of a row to the answer, which is where the local data model is defined.
 *
 * @author jens dietrich
 */
public class EcosystemsLocalCacheTest {

    private static EcosystemsComponentDataProvider provider;
    private static Connection db;

    @BeforeAll
    static void buildCache() throws SQLException {
        provider = new EcosystemsComponentDataProvider();
        // one in-memory database, kept open for the whole test; the schema matches ecosyste-ms/critical
        db = DriverManager.getConnection("jdbc:sqlite::memory:");
        try (Statement s = db.createStatement()) {
            s.executeUpdate("CREATE TABLE packages (id INTEGER, ecosystem TEXT, name TEXT, purl TEXT, "
                    + "namespace TEXT, description TEXT, homepage TEXT, repository_url TEXT, licenses TEXT, "
                    + "normalized_licenses TEXT, latest_version TEXT, versions_count INTEGER, downloads INTEGER, "
                    + "downloads_period TEXT, dependent_packages_count INTEGER, dependent_repos_count INTEGER, "
                    + "first_release_at TEXT, latest_release_at TEXT, last_synced_at TEXT, keywords TEXT, "
                    + "created_at TEXT)");
            s.executeUpdate("CREATE TABLE repo_metadata (package_id INTEGER, owner TEXT, repo_name TEXT, "
                    + "full_name TEXT, host TEXT, language TEXT, stargazers_count INTEGER, forks_count INTEGER, "
                    + "open_issues_count INTEGER, archived INTEGER, fork INTEGER)");
            s.executeUpdate("CREATE TABLE advisories (id INTEGER, package_id INTEGER, uuid TEXT, url TEXT, "
                    + "title TEXT, description TEXT, severity TEXT, published_at TEXT, cvss_score REAL)");
            s.executeUpdate("CREATE TABLE build_info (id INTEGER, built_at TEXT, package_count INTEGER, "
                    + "version_count INTEGER, advisory_count INTEGER)");

            // an npm package, which has maintainers in the real index (the cache does not store them)
            s.executeUpdate("INSERT INTO packages VALUES (1,'npm','base62','pkg:npm/base62',NULL,"
                    + "'JavaScript Base62 encode/decoder','https://github.com/base62/base62.js',"
                    + "'https://github.com/base62/base62.js','MIT','[\"MIT\"]','3.0.0',18,NULL,'last-month',"
                    + "54,3400,'2012-02-24T00:00:00Z','2021-08-18T00:00:00Z','2026-10-27T00:00:00Z',"
                    + "'base62 encode decode','2012-02-24T00:00:00Z')");
            s.executeUpdate("INSERT INTO repo_metadata VALUES (1,'base62','base62.js','base62/base62.js',"
                    + "'GitHub','JavaScript',158,24,0,0,0)");

            // a maven package, which has no maintainer accounts
            s.executeUpdate("INSERT INTO packages VALUES (2,'maven','org.apache.logging.log4j:log4j-api',"
                    + "'pkg:maven/org.apache.logging.log4j/log4j-api','org.apache.logging.log4j',"
                    + "'The Apache Log4j API','https://logging.apache.org/log4j/2.x/',"
                    + "'https://github.com/apache/logging-log4j2','Apache-2.0','[\"Apache-2.0\"]','2.26.1',"
                    + "200,NULL,'last-month',7277,99999,'2014-07-12T00:00:00Z','2026-01-01T00:00:00Z',"
                    + "'2026-10-27T00:00:00Z',NULL,'2014-07-12T00:00:00Z')");
            s.executeUpdate("INSERT INTO repo_metadata VALUES (2,'apache','logging-log4j2',"
                    + "'apache/logging-log4j2','GitHub','Java',3640,1749,228,0,0)");
            s.executeUpdate("INSERT INTO advisories VALUES (10,2,'GSA-abc',"
                    + "'https://github.com/advisories/GHSA-abc','Log4Shell','desc','CRITICAL',"
                    + "'2021-12-10T00:00:00Z',10.0)");

            s.executeUpdate("INSERT INTO build_info VALUES (1,'2026-10-27T11:21:55.838Z',9730,1094280,5763)");
        }
    }

    @AfterAll
    static void closeCache() throws SQLException {
        if (db != null) {
            db.close();
        }
    }

    @Test
    public void testAPurlIsMappedToApiConsistentFields() throws Exception {
        Map<String, Object> data = provider.queryLocal(db, "pkg:npm/base62");
        assertEquals("base62", data.get("name"));
        assertEquals("npm", data.get("ecosystem"));
        assertEquals("https://github.com/base62/base62.js", data.get("repository_url"));
        assertEquals(List.of("MIT"), data.get("normalized_licenses"));
        // the space-separated keywords column becomes keywords_array, as on the API
        assertEquals(List.of("base62", "encode", "decode"), data.get("keywords_array"));
        assertEquals("3.0.0", data.get("latest_release_number"));
        assertEquals("pkg:npm/base62", data.get("purl"));
        // a null column (downloads) is left out, not reported as empty
        assertFalse(data.containsKey("downloads"), "a null column is omitted");
    }

    @Test
    public void testTheRepoMetricsAreInRepoMetadataAndPromotedToTopLevel() throws Exception {
        Map<String, Object> data = provider.queryLocal(db, "pkg:npm/base62");
        Map<?, ?> repo = (Map<?, ?>) data.get("repo_metadata");
        assertEquals(158L, repo.get("stargazers_count"));
        assertEquals(24L, repo.get("forks_count"));
        assertEquals(0L, repo.get("open_issues_count"));
        assertEquals(Boolean.FALSE, repo.get("archived"));
        // promoted to the top level, as on the API path
        assertEquals(158L, data.get("stargazers_count"));
        assertEquals(24L, data.get("forks_count"));
        // the cache has no watcher count, so there is no subscribers_count to promote
        assertFalse(data.containsKey("subscribers_count"), "the cache has no watcher count");
    }

    @Test
    public void testAnNpmPackageHasNoMaintainersNoteFromTheCache() throws Exception {
        // npm is not one of the no-account ecosystems, so an absent maintainers field stays absent
        Map<String, Object> data = provider.queryLocal(db, "pkg:npm/base62");
        assertFalse(data.containsKey("maintainers"));
        assertFalse(data.containsKey(EcosystemsComponentDataProvider.MAINTAINERS_NOTE));
    }

    @Test
    public void testAMavenPackageGetsTheMaintainersRuleAndItsAdvisories() throws Exception {
        Map<String, Object> data = provider.queryLocal(db, "pkg:maven/org.apache.logging.log4j/log4j-api");
        assertEquals(EcosystemsComponentDataProvider.MAINTAINERS_NOT_APPLICABLE, data.get("maintainers"));
        assertTrue(String.valueOf(data.get(EcosystemsComponentDataProvider.MAINTAINERS_NOTE))
                .toLowerCase().contains("maven"));
        assertEquals(3640L, data.get("stargazers_count"));
        assertEquals(228L, data.get("open_issues_count"));

        Object advisories = data.get("advisories");
        assertTrue(advisories instanceof List);
        Map<?, ?> advisory = (Map<?, ?>) ((List<?>) advisories).get(0);
        assertEquals("GSA-abc", advisory.get("uuid"));
        assertEquals("CRITICAL", advisory.get("severity"));
        assertEquals(10.0, ((Number) advisory.get("cvss_score")).doubleValue());
    }

    @Test
    public void testAVersionedPurlStillMatchesTheVersionlessPackage() throws Exception {
        // the cache purl has no version, so the version is stripped before the lookup
        Map<String, Object> data = provider.queryLocal(db, "pkg:npm/base62@2.0.1");
        assertEquals("base62", data.get("name"));
    }

    @Test
    public void testAMissOrAnUnkeyedIdReturnsNull() throws Exception {
        assertNull(provider.queryLocal(db, "pkg:npm/does-not-exist"));
        assertNull(provider.queryLocal(db, "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"));
    }

    @Test
    public void testTheBuildRecordIsRead() throws Exception {
        Map<String, Object> info = provider.readBuildInfo(db);
        assertEquals("2026-10-27T11:21:55.838Z", info.get("built_at"));
        assertEquals(9730L, info.get("package_count"));
        assertEquals(1094280L, info.get("version_count"));
        assertEquals(5763L, info.get("advisory_count"));
    }

    @Test
    public void testTheMetaPropertiesComeFirst() {
        Map<String, Object> local = provider.withLocalMeta(new java.util.LinkedHashMap<>(Map.of("name", "x")));
        assertEquals(List.of(EcosystemsComponentDataProvider.META_SOURCE,
                        EcosystemsComponentDataProvider.META_SOURCE_CDB,
                        EcosystemsComponentDataProvider.META_SOURCE_CACHED, "name"),
                List.copyOf(local.keySet()));
        assertEquals(EcosystemsComponentDataProvider.SOURCE_LOCAL,
                local.get(EcosystemsComponentDataProvider.META_SOURCE));
        // a local answer was not served from the in-memory cache
        assertEquals(Boolean.FALSE, local.get(EcosystemsComponentDataProvider.META_SOURCE_CACHED));

        Map<String, Object> api = provider.withApiMeta(
                new java.util.LinkedHashMap<>(Map.of("name", "x")), "https://packages.ecosyste.ms/q");
        assertEquals(List.of(EcosystemsComponentDataProvider.META_SOURCE,
                        EcosystemsComponentDataProvider.META_SOURCE_API,
                        EcosystemsComponentDataProvider.META_SOURCE_API_POOL,
                        EcosystemsComponentDataProvider.META_SOURCE_CACHED, "name"),
                List.copyOf(api.keySet()));
        assertEquals(EcosystemsComponentDataProvider.SOURCE_API,
                api.get(EcosystemsComponentDataProvider.META_SOURCE));
        assertEquals("https://packages.ecosyste.ms/q",
                api.get(EcosystemsComponentDataProvider.META_SOURCE_API));
        // this provider was built with no api key and no polite-pool email, so the request is on the public pool
        assertEquals(EcosystemsComponentDataProvider.POOL_PUBLIC,
                api.get(EcosystemsComponentDataProvider.META_SOURCE_API_POOL));
        // a local answer makes no request, so it carries no pool property
        assertFalse(local.containsKey(EcosystemsComponentDataProvider.META_SOURCE_API_POOL));
        // a freshly built API answer is not (yet) from the cache
        assertEquals(Boolean.FALSE, api.get(EcosystemsComponentDataProvider.META_SOURCE_CACHED));
    }
}
