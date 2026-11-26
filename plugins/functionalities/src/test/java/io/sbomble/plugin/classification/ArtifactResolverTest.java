package io.sbomble.plugin.classification;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ArtifactResolverTest {
    @TempDir Path temporary;

    private ArtifactResolver resolver(Map<String, String> settings, Map<String, byte[]> responses, List<URI> requests) throws Exception {
        return new ArtifactResolver(ComponentClassificationProviderTest.context(temporary.resolve("work"), settings), (uri, limit) -> {
            requests.add(uri);
            byte[] bytes = responses.get(uri.toString());
            if (bytes == null) throw new IOException("No fixture response for " + uri);
            return bytes;
        });
    }

    private static String hash(byte[] bytes, String algorithm) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(bytes));
    }

    @Test void mavenPrefersExactLocalArtifactIncludingClassifierAndType() throws Exception {
        Path repository = temporary.resolve("repository");
        Path artifact = repository.resolve("com/example/demo/1.2/demo-1.2-tests.zip");
        Files.createDirectories(artifact.getParent());
        Files.writeString(artifact, "fixture");
        var requests = new ArrayList<URI>();
        var resolver = resolver(Map.of("mavenRepository", repository.toString()), Map.of(), requests);
        var result = resolver.resolve(Purl.parse("pkg:maven/com.example/demo@1.2?type=zip&classifier=tests"));
        assertEquals(artifact, result.file());
        assertTrue(requests.isEmpty());
    }

    @Test void mavenDownloadsOnceAndReusesCacheOffline() throws Exception {
        String url = "https://repo.maven.apache.org/maven2/com/example/demo/1.2/demo-1.2.jar";
        var requests = new ArrayList<URI>();
        Map<String, String> settings = Map.of("mavenRepository", temporary.resolve("empty").toString());
        var resolver = resolver(settings, Map.of(url, new byte[]{1, 2, 3}), requests);
        var purl = Purl.parse("pkg:maven/com.example/demo@1.2");
        var first = resolver.resolve(purl);
        assertArrayEquals(new byte[]{1, 2, 3}, Files.readAllBytes(first.file()));
        assertEquals(first, resolver.resolve(purl));
        var offline = resolver(Map.of("offline", "true", "mavenRepository", temporary.resolve("empty").toString()), Map.of(), requests);
        assertEquals(first, offline.resolve(purl));
        assertEquals(List.of(URI.create(url)), requests);
        assertThrows(IOException.class, () -> offline.resolve(Purl.parse("pkg:maven/com.example/demo@1.3")));
    }

    @Test void scopedNpmUsesReleaseMetadataAndVerifiesItsDigest() throws Exception {
        byte[] bytes = "npm tar fixture".getBytes(StandardCharsets.UTF_8);
        String metadata = "https://registry.npmjs.org/%40example%2Fdemo/1.2.3";
        String tarball = "https://registry.npmjs.org/@example/demo/-/demo-1.2.3.tgz";
        String json = "{\"version\":\"1.2.3\",\"dist\":{\"tarball\":\"" + tarball + "\",\"shasum\":\"" + hash(bytes, "SHA-1") + "\"}}";
        var requests = new ArrayList<URI>();
        var resolver = resolver(Map.of(), Map.of(metadata, json.getBytes(StandardCharsets.UTF_8), tarball, bytes), requests);
        var purl = Purl.parse("pkg:npm/%40example/demo@1.2.3");
        var artifact = resolver.resolve(purl);
        assertArrayEquals(bytes, Files.readAllBytes(artifact.file()));
        assertEquals(tarball, artifact.source());
        var offline = resolver(Map.of("offline", "true"), Map.of(), requests);
        assertEquals(artifact, offline.resolve(purl));
        assertEquals(2, requests.size());
        Files.writeString(artifact.file(), "tampered");
        assertThrows(IOException.class, () -> offline.resolve(purl));
    }

    @Test void badDigestsAndForeignHostsAreRejectedWithoutCachingTheArtifact() throws Exception {
        String metadata = "https://registry.npmjs.org/demo/1.2.3";
        String tarball = "https://registry.npmjs.org/demo/-/demo-1.2.3.tgz";
        String json = "{\"version\":\"1.2.3\",\"dist\":{\"tarball\":\"" + tarball + "\",\"shasum\":\"" + "0".repeat(40) + "\"}}";
        var requests = new ArrayList<URI>();
        var resolver = resolver(Map.of(), Map.of(metadata, json.getBytes(StandardCharsets.UTF_8), tarball, new byte[]{1}), requests);
        assertThrows(IOException.class, () -> resolver.resolve(Purl.parse("pkg:npm/demo@1.2.3")));
        String foreign = json.replace(tarball, "https://example.com/demo.tgz");
        var other = resolver(Map.of(), Map.of(metadata.replace("1.2.3", "2.0.0"), foreign.replace("1.2.3", "2.0.0").getBytes(StandardCharsets.UTF_8)), requests);
        assertThrows(IOException.class, () -> other.resolve(Purl.parse("pkg:npm/demo@2.0.0")));
        assertFalse(requests.stream().anyMatch(uri -> uri.getHost().equals("example.com")));
    }

    @Test void pythonPrefersSourceDistributionAndVerifiesSha256() throws Exception {
        byte[] source = "python sdist fixture".getBytes(StandardCharsets.UTF_8);
        String metadata = "https://pypi.org/pypi/demo/1.0/json";
        String tarball = "https://files.pythonhosted.org/packages/demo-1.0.tar.gz";
        String json = "{\"urls\":[{\"filename\":\"demo-1.0.whl\",\"packagetype\":\"bdist_wheel\"},"
                + "{\"filename\":\"demo-1.0.tar.gz\",\"packagetype\":\"sdist\",\"url\":\"" + tarball + "\","
                + "\"digests\":{\"sha256\":\"" + hash(source, "SHA-256") + "\"}}]}";
        var requests = new ArrayList<URI>();
        var resolver = resolver(Map.of(), Map.of(metadata, json.getBytes(StandardCharsets.UTF_8), tarball, source), requests);
        var artifact = resolver.resolve(Purl.parse("pkg:pypi/demo@1.0"));
        assertEquals(tarball, artifact.source());
        assertArrayEquals(source, Files.readAllBytes(artifact.file()));
    }

    @Test void pathsCannotEscapeTheMavenRepositoryAndFloatingVersionsAreRejected() throws Exception {
        var requests = new ArrayList<URI>();
        var resolver = resolver(Map.of(), Map.of(), requests);
        for (String purl : List.of("pkg:maven/com.example/demo@1.0-SNAPSHOT", "pkg:maven/com.example/demo@1%2F2",
                "pkg:maven/com.example/demo@1.0?classifier=..%2Fescape", "pkg:npm/demo@latest")) {
            assertThrows(IllegalArgumentException.class, () -> resolver.resolve(Purl.parse(purl)), purl);
        }
        assertTrue(requests.isEmpty());
    }
}
