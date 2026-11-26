/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.spi.ServiceUnavailableException;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/** Persistent purl-keyed LRU. The lock covers use of the artifact so eviction cannot race analysis. */
final class PackageCache {
    static final int MAX_PACKAGES = 1000;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final ConcurrentHashMap<Path, Object> LOCKS = new ConcurrentHashMap<>();
    private record Entry(String purl, String filename, String source, String sha256) {}
    @FunctionalInterface interface Loader {
        ArtifactResolver.Artifact load(Path staging) throws IOException, InterruptedException, ServiceUnavailableException;
    }
    @FunctionalInterface interface Action<T> {
        T apply(ArtifactResolver.Artifact artifact) throws ServiceUnavailableException;
    }
    private final Path work;

    PackageCache(Path work) {
        this.work = work.toAbsolutePath().normalize();
    }

    <T> T use(String purl, Loader loader, Action<T> action)
            throws IOException, InterruptedException, ServiceUnavailableException {
        Files.createDirectories(work);
        // Resolve aliases before selecting the JVM lock; the file lock also protects separate servers.
        Path root = work.toRealPath();
        synchronized (LOCKS.computeIfAbsent(root, ignored -> new Object())) {
            try (var channel = FileChannel.open(root.resolve("packages.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 var lock = channel.lock()) {
                Path packages = root.resolve("packages");
                Files.createDirectories(packages);
                deleteTree(root.resolve("artifacts")); // Superseded, unbounded URL-keyed cache.
                try (var paths = Files.list(packages)) {
                    for (Path path : paths.filter(p -> p.getFileName().toString().startsWith(".download-")).toList()) deleteTree(path);
                }
                String key = digest(purl.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                Path directory = packages.resolve(key);
                if (Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                    Entry entry = JSON.readValue(directory.resolve("entry.json").toFile(), Entry.class);
                    if (!purl.equals(entry.purl()) || entry.filename() == null
                            || !Path.of(entry.filename()).getFileName().toString().equals(entry.filename())) {
                        throw new IOException("Invalid package cache entry for " + purl);
                    }
                    Path artifact = directory.resolve(entry.filename());
                    if (!Files.isRegularFile(artifact, LinkOption.NOFOLLOW_LINKS)
                            || !digest(artifact).equals(entry.sha256())) throw new IOException("Cached artifact checksum mismatch: " + purl);
                    touch(directory, entries(packages));
                    prune(packages, MAX_PACKAGES);
                    return action.apply(new ArtifactResolver.Artifact(artifact, entry.source()));
                }
                prune(packages, MAX_PACKAGES);
                Path staging = Files.createTempDirectory(packages, ".download-");
                try {
                    var downloaded = loader.load(staging);
                    Path file = downloaded.file();
                    if (!file.getParent().equals(staging) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("Package loader must produce a regular file in its staging directory");
                    }
                    var entry = new Entry(purl, file.getFileName().toString(), downloaded.source(), digest(file));
                    JSON.writeValue(staging.resolve("entry.json").toFile(), entry);
                    prune(packages, MAX_PACKAGES - 1);
                    Files.move(staging, directory, StandardCopyOption.ATOMIC_MOVE);
                    touch(directory, entries(packages));
                    return action.apply(new ArtifactResolver.Artifact(directory.resolve(entry.filename()), entry.source()));
                } finally {
                    deleteTree(staging);
                }
            }
        }
    }

    private static List<Path> entries(Path packages) throws IOException {
        try (var paths = Files.list(packages)) {
            return paths.filter(p -> p.getFileName().toString().matches("[a-f0-9]{64}"))
                    .filter(p -> Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)).toList();
        }
    }

    private static void touch(Path directory, List<Path> entries) throws IOException {
        long latest = System.currentTimeMillis();
        for (Path path : entries) latest = Math.max(latest, Files.getLastModifiedTime(path).toMillis() + 1);
        Files.setLastModifiedTime(directory, FileTime.fromMillis(latest));
    }

    private static void prune(Path packages, int limit) throws IOException {
        var entries = new java.util.ArrayList<>(entries(packages));
        var ages = new java.util.HashMap<Path, FileTime>();
        for (Path path : entries) ages.put(path, Files.getLastModifiedTime(path));
        entries.sort(Comparator.comparing(ages::get));
        for (int i = 0; i < entries.size() - limit; i++) deleteTree(entries.get(i));
    }

    private static String digest(Path file) throws IOException {
        var digest = sha256();
        try (var stream = Files.newInputStream(file)) {
            byte[] buffer = new byte[8192];
            for (int count; (count = stream.read(buffer)) != -1;) digest.update(buffer, 0, count);
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static String digest(byte[] bytes) { return HexFormat.of().formatHex(sha256().digest(bytes)); }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException exception) { throw new IllegalStateException(exception); }
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return;
        try (var paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
        }
    }
}
