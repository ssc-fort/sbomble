/* Copyright Jens Dietrich 2026. */
package io.sbomble.plugin.classification;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.spi.Context;
import io.sbomble.spi.ServiceUnavailableException;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/** Resolves exact releases without installing packages or running package managers. */
final class ArtifactResolver {
    record Artifact(Path file, String source) {}
    @FunctionalInterface interface Fetcher {
        byte[] fetch(URI uri, int limit) throws IOException, InterruptedException;
    }
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_ARTIFACT = 256 * 1024 * 1024;
    private static final int MAX_METADATA = 8 * 1024 * 1024;
    private final Context context;
    private final Map<String, Path> artifacts;
    private final Path mavenRepository;
    private final boolean offline;
    private final Fetcher fetcher;

    ArtifactResolver(Context context) throws IOException {
        this(context, httpFetcher());
    }

    ArtifactResolver(Context context, Fetcher fetcher) throws IOException {
        this.context = context;
        this.fetcher = fetcher;
        String offlineSetting = context.setting("offline").orElse("false");
        if (!offlineSetting.equalsIgnoreCase("true") && !offlineSetting.equalsIgnoreCase("false")) {
            throw new IllegalArgumentException("offline must be true or false");
        }
        offline = Boolean.parseBoolean(offlineSetting);
        mavenRepository = Path.of(context.setting("mavenRepository")
                .orElse(Path.of(System.getProperty("user.home"), ".m2", "repository").toString()));
        artifacts = new LinkedHashMap<>();
        var manifest = context.setting("artifacts");
        if (manifest.isPresent()) {
            Path path = Path.of(manifest.get()).toAbsolutePath();
            JsonNode entries = JSON.readTree(Files.readString(path));
            if (entries == null || !entries.isObject()) throw new IOException("artifacts must name a JSON object mapping purls to files");
            var fields = entries.fields();
            while (fields.hasNext()) {
                var entry = fields.next();
                Purl purl = Purl.parse(entry.getKey());
                if (purl == null || !entry.getValue().isTextual()) throw new IOException("Invalid artifact mapping: " + entry.getKey());
                artifacts.put(purl.canonical(), path.getParent().resolve(entry.getValue().asText()).normalize());
            }
        }
    }

    Artifact resolve(Purl purl) throws IOException, InterruptedException, ServiceUnavailableException {
        return withArtifact(purl, artifact -> artifact);
    }

    /** Holds the cache lease through analysis so an in-use file cannot be evicted. */
    <T> T withArtifact(Purl purl, PackageCache.Action<T> action)
            throws IOException, InterruptedException, ServiceUnavailableException {
        Path local = artifacts.get(purl.canonical());
        if (local != null) {
            if (!Files.exists(local)) throw new IOException("Configured artifact does not exist: " + local);
            return action.apply(new Artifact(local, local.toUri().toString()));
        }
        var supportedQualifiers = purl.type().equals("maven") ? java.util.Set.of("type", "classifier") : java.util.Set.<String>of();
        if (!supportedQualifiers.containsAll(purl.qualifiers().keySet())) {
            throw new IllegalArgumentException("Artifact qualifiers require a local artifact mapping: " + purl.qualifiers().keySet());
        }
        if (purl.type().equals("npm") && !purl.version().matches("\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?")) {
            throw new IllegalArgumentException("npm requires an exact version, not a tag or range");
        }
        if (purl.type().equals("maven")) {
            var localMaven = mavenArtifact(purl);
            if (Files.isRegularFile(localMaven.file())) return action.apply(localMaven);
        }
        return new PackageCache(context.workingDirectory()).use(purl.canonical(), directory -> {
            if (offline) throw new IOException("Package is not cached and offline mode is enabled: " + purl.canonical());
            return switch (purl.type()) {
                case "maven" -> {
                    var artifact = mavenArtifact(purl);
                    String relative = mavenRepository.relativize(artifact.file()).toString().replace('\\', '/');
                    yield download(URI.create("https://repo.maven.apache.org/maven2/" + relative), artifact.file().getFileName().toString(), null, directory);
                }
                case "npm" -> npm(purl, directory);
                case "pypi" -> python(purl, directory);
                default -> throw new IllegalArgumentException("Unsupported package ecosystem: " + purl.type());
            };
        }, action);
    }

    private Artifact mavenArtifact(Purl purl) {
        String group = segment(purl.namespace());
        if (group.contains("..")) throw new IllegalArgumentException("Invalid Maven group: " + group);
        String name = segment(purl.name());
        String version = segment(purl.version());
        if (version.endsWith("-SNAPSHOT")) throw new IllegalArgumentException("Maven snapshots require a local artifact mapping");
        String extension = purl.qualifiers().getOrDefault("type", "jar");
        if (!java.util.Set.of("jar", "war", "zip", "pom").contains(extension)) {
            throw new IllegalArgumentException("Unsupported Maven artifact type: " + extension);
        }
        String classifier = purl.qualifiers().get("classifier");
        String filename = name + "-" + version + (classifier == null ? "" : "-" + segment(classifier)) + "." + extension;
        String relative = group.replace('.', '/') + "/" + name + "/" + version + "/" + filename;
        Path file = mavenRepository.resolve(relative);
        return new Artifact(file, file.toUri().toString());
    }

    private Artifact npm(Purl purl, Path directory) throws IOException, InterruptedException {
        String name = purl.namespace() == null ? purl.name() : purl.namespace() + "/" + purl.name();
        URI metadata = URI.create("https://registry.npmjs.org/" + encode(name) + "/" + encode(purl.version()));
        JsonNode release = metadata(metadata, directory);
        if (!purl.version().equals(release.path("version").asText())) throw new IOException("npm returned a different version");
        JsonNode dist = release.path("dist");
        URI uri = registryUri(dist.path("tarball").asText(), "registry.npmjs.org");
        String sha1 = dist.path("shasum").asText();
        if (!sha1.matches("[a-fA-F0-9]{40}")) throw new IOException("npm release has no valid shasum");
        return download(uri, "package.tgz", new Checksum("SHA-1", sha1), directory);
    }

    private Artifact python(Purl purl, Path directory) throws IOException, InterruptedException {
        JsonNode release = metadata(URI.create("https://pypi.org/pypi/" + encode(purl.name()) + "/" + encode(purl.version()) + "/json"), directory);
        // Prefer source distributions; otherwise select a deterministic wheel, without assuming host compatibility.
        JsonNode selected = null;
        for (JsonNode entry : release.path("urls")) {
            String filename = entry.path("filename").asText();
            if (!(filename.endsWith(".tar.gz") || filename.endsWith(".zip") || filename.endsWith(".whl"))) continue;
            if (selected == null || (entry.path("packagetype").asText().equals("sdist")
                    && !selected.path("packagetype").asText().equals("sdist"))
                    || (entry.path("packagetype").asText().equals(selected.path("packagetype").asText())
                    && filename.compareTo(selected.path("filename").asText()) < 0)) selected = entry;
        }
        if (selected == null) throw new IOException("PyPI release has no supported source distribution or wheel");
        URI uri = registryUri(selected.path("url").asText(), "files.pythonhosted.org");
        String sha256 = selected.path("digests").path("sha256").asText();
        if (!sha256.matches("[a-fA-F0-9]{64}")) throw new IOException("PyPI release has no valid SHA-256");
        return download(uri, segment(selected.path("filename").asText()), new Checksum("SHA-256", sha256), directory);
    }

    private JsonNode metadata(URI uri, Path directory) throws IOException, InterruptedException {
        byte[] bytes = fetcher.fetch(uri, MAX_METADATA);
        Files.write(directory.resolve("metadata.json"), bytes);
        return JSON.readTree(bytes);
    }

    private record Checksum(String algorithm, String value) {}

    private Artifact download(URI uri, String filename, Checksum checksum, Path directory)
            throws IOException, InterruptedException {
        byte[] bytes = fetcher.fetch(uri, MAX_ARTIFACT);
        if (checksum != null) verify(bytes, checksum);
        Path destination = directory.resolve(filename);
        Files.write(destination, bytes);
        return new Artifact(destination, uri.toString());
    }

    private static void verify(byte[] bytes, Checksum checksum) throws IOException {
        if (!hash(bytes, checksum.algorithm()).equalsIgnoreCase(checksum.value())) throw new IOException("Artifact checksum mismatch");
    }

    private static String hash(byte[] bytes, String algorithm) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(bytes)); }
        catch (NoSuchAlgorithmException exception) { throw new IllegalStateException(exception); }
    }

    private static String segment(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_][A-Za-z0-9._+-]*") || value.equals(".") || value.equals("..")) {
            throw new IllegalArgumentException("Unsupported artifact coordinate: " + value);
        }
        return value;
    }

    private static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20"); }

    private static URI registryUri(String value, String host) throws IOException {
        try {
            URI uri = URI.create(value);
            if (!"https".equals(uri.getScheme()) || !host.equals(uri.getHost()) || uri.getUserInfo() != null
                    || uri.getPort() != -1 || uri.getFragment() != null) throw new IOException("Unexpected registry artifact URL: " + value);
            return uri;
        } catch (IllegalArgumentException exception) { throw new IOException("Invalid registry URL", exception); }
    }

    private static Fetcher httpFetcher() {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        return (uri, limit) -> {
            var request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(60))
                    .header("User-Agent", "sbomble-functionalities").GET().build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (var stream = response.body()) {
                if (response.statusCode() != 200) throw new IOException("HTTP " + response.statusCode() + " fetching " + uri);
                byte[] bytes = stream.readNBytes(limit + 1);
                if (bytes.length > limit) throw new IOException("Download size limit exceeded: " + uri);
                return bytes;
            }
        };
    }
}
