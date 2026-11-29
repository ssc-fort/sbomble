package org.sscfort.functmapping.classifier.internal;

import static org.junit.jupiter.api.Assertions.*;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

/** Loads pinned upstream artifacts from test resources; never uses a package registry at test time. */
public final class TestPackages {
    private static final String ROOT = "/org/sscfort/functmapping/classifier/";
    private TestPackages() {}

    public static File copyArtifact(Path destination, String resource) throws Exception {
        byte[] bytes;
        try (var stream = TestPackages.class.getResourceAsStream(ROOT + resource)) {
            assertNotNull(stream, "Missing package resource: " + resource);
            bytes = stream.readAllBytes();
        }
        Map<String, String> checksums = new HashMap<>();
        try (var stream = TestPackages.class.getResourceAsStream(ROOT + "SHA256SUMS")) {
            assertNotNull(stream, "Missing artifact checksums");
            for (String line : new String(stream.readAllBytes(), StandardCharsets.UTF_8).lines().toList()) {
                if (line.isBlank()) continue;
                String[] fields = line.split("  ", 2);
                checksums.put(fields[1], fields[0]);
            }
        }
        assertTrue(checksums.containsKey(resource), "Missing checksum for " + resource);
        assertEquals(checksums.get(resource), HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)),
                "Package fixture checksum mismatch: " + resource);
        Files.createDirectories(destination);
        Path file = destination.resolve(Path.of(resource).getFileName());
        Files.write(file, bytes);
        return file.toFile();
    }
}
