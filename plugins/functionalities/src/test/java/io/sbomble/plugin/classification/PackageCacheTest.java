package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class PackageCacheTest {
    @TempDir Path work;

    private static String digest(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private Path seed(String purl, long age) throws Exception {
        Path directory = work.resolve("packages").resolve(digest(purl.getBytes(StandardCharsets.UTF_8)));
        Files.createDirectories(directory);
        byte[] bytes = purl.getBytes(StandardCharsets.UTF_8);
        Files.write(directory.resolve("package.jar"), bytes);
        new ObjectMapper().writeValue(directory.resolve("entry.json").toFile(), Map.of(
                "purl", purl, "filename", "package.jar", "source", "https://example.com/package.jar", "sha256", digest(bytes)));
        Files.setLastModifiedTime(directory, FileTime.fromMillis(age));
        return directory;
    }

    private static ArtifactResolver.Artifact load(Path directory) throws IOException {
        return new ArtifactResolver.Artifact(Files.writeString(directory.resolve("package.jar"), "fixture"), "https://example.com/package.jar");
    }

    private long count() throws IOException {
        try (var paths = Files.list(work.resolve("packages"))) { return paths.count(); }
    }

    @Test void evictsLeastRecentlyUsedPackageAtTheActualThousandPackageLimit() throws Exception {
        Path oldest = null;
        Path nextOldest = null;
        for (int i = 0; i < PackageCache.MAX_PACKAGES; i++) {
            Path entry = seed("pkg:maven/example/library@" + i, i + 1);
            if (i == 0) oldest = entry;
            if (i == 1) nextOldest = entry;
        }
        var cache = new PackageCache(work);
        cache.use("pkg:maven/example/library@0", path -> { throw new AssertionError("Cache hit must not download"); }, a -> a);
        cache.use("pkg:maven/example/library@1000", PackageCacheTest::load, a -> a);
        assertEquals(1000, count());
        assertTrue(Files.exists(oldest));
        assertFalse(Files.exists(nextOldest));
        // A fresh instance reuses both the entry and its persisted access order.
        var restarted = new PackageCache(work);
        restarted.use("pkg:maven/example/library@0", path -> { throw new AssertionError("Cache must survive restart"); }, a -> a);
        restarted.use("pkg:maven/example/library@1001", PackageCacheTest::load, a -> a);
        assertEquals(1000, count());
        assertTrue(Files.exists(oldest));
    }

    @Test void failedDownloadsAndLegacyUrlCacheLeaveNoUnboundedData() throws Exception {
        Files.createDirectories(work.resolve("artifacts/old-url"));
        Files.writeString(work.resolve("artifacts/old-url/metadata.json"), "old metadata");
        Files.createDirectories(work.resolve("packages/.download-interrupted"));
        var cache = new PackageCache(work);
        assertThrows(IOException.class, () -> cache.use("pkg:npm/demo@1.0.0", path -> {
            Files.writeString(path.resolve("metadata.json"), "partial metadata");
            throw new IOException("Download failed");
        }, a -> a));
        assertFalse(Files.exists(work.resolve("artifacts")));
        assertEquals(0, count());
    }

    @Test void keyIncludesVersionAndQualifiersEvenWhenArtifactUrlsAreIdentical() throws Exception {
        var cache = new PackageCache(work);
        for (String purl : java.util.List.of("pkg:maven/example/library@1", "pkg:maven/example/library@2",
                "pkg:maven/example/library@1?classifier=tests")) cache.use(purl, PackageCacheTest::load, a -> a);
        assertEquals(3, count());
    }

    @Test void anotherInstanceCannotModifyTheCacheWhileAnArtifactIsBeingAnalysed() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var attempted = new CountDownLatch(1);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> new PackageCache(work).use("pkg:npm/demo@1.0.0", PackageCacheTest::load, artifact -> {
                entered.countDown();
                try { assertTrue(release.await(5, TimeUnit.SECONDS)); }
                catch (InterruptedException exception) { throw new AssertionError(exception); }
                assertTrue(Files.isRegularFile(artifact.file()));
                return true;
            }));
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            var second = executor.submit(() -> {
                attempted.countDown();
                return new PackageCache(work).use("pkg:npm/demo@2.0.0", PackageCacheTest::load, a -> true);
            });
            assertTrue(attempted.await(5, TimeUnit.SECONDS));
            assertThrows(TimeoutException.class, () -> second.get(100, TimeUnit.MILLISECONDS));
            release.countDown();
            assertTrue(first.get(5, TimeUnit.SECONDS));
            assertTrue(second.get(5, TimeUnit.SECONDS));
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }
}
