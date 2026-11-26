package org.sscfort.functmapping.classifier.internal;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipFile;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;

/** Reads source members in memory; never extracts package files or follows package symlinks. */
public final class PackageSources {
    public enum Language { PYTHON, JAVASCRIPT }
    public record Unit(String name, Language language, String text) {}
    public record Contents(List<Unit> units, Set<String> pythonModules) {}
    private static final int MAX_FILE = 32 * 1024 * 1024;
    private static final long MAX_PACKAGE = 256L * 1024 * 1024;
    private static final Set<String> DEPENDENCY_DIRS = Set.of("node_modules", ".venv", "venv", "site-packages",
            "__pycache__", ".git", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache");
    private static final Pattern ENCODING = Pattern.compile("(?m)^[ \\t\\f]*#.*?coding[:=]\\s*([-\\w.]+)");

    public static boolean include(String name) {
        for (String part : name.replace('\\', '/').split("/")) if (DEPENDENCY_DIRS.contains(part)) return false;
        return true;
    }

    public static List<Path> directoryFiles(Path root) throws IOException {
        var result = new ArrayList<Path>();
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override public FileVisitResult preVisitDirectory(Path directory, BasicFileAttributes attributes) {
                return include(root.relativize(directory).toString()) ? FileVisitResult.CONTINUE : FileVisitResult.SKIP_SUBTREE;
            }
            @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                if (attributes.isRegularFile()) result.add(file);
                return FileVisitResult.CONTINUE;
            }
        });
        result.sort(Comparator.naturalOrder());
        return result;
    }

    public static boolean sourceName(String name) { return language(name) != null; }
    public static boolean sourceArchive(String name) {
        name = name.toLowerCase(Locale.ROOT);
        return name.endsWith(".tgz") || name.endsWith(".tar.gz") || name.endsWith(".tar") || name.endsWith(".whl");
    }
    private static Language language(String name) {
        name = name.toLowerCase(Locale.ROOT);
        if (name.endsWith(".py")) return Language.PYTHON;
        if (name.endsWith(".js") || name.endsWith(".mjs") || name.endsWith(".cjs") || name.endsWith(".jsx")) return Language.JAVASCRIPT;
        return null;
    }

    public static Contents read(Path input) throws IOException {
        if (!Files.exists(input)) throw new IOException("Input does not exist: " + input);
        boolean directory = Files.isDirectory(input);
        if (!directory && !Files.isRegularFile(input)) throw new IOException("Input is not a regular file: " + input);
        var collector = new Collector();
        String filename = input.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!directory && !sourceName(filename) && !sourceArchive(filename)
                && !(filename.endsWith(".jar") || filename.endsWith(".zip") || filename.endsWith(".war")
                || filename.endsWith(".class") || filename.endsWith(".pom"))) {
            throw new IllegalArgumentException("Unsupported package input: " + input);
        }
        if (Files.isDirectory(input)) {
            for (Path file : directoryFiles(input)) {
                String name = input.relativize(file).toString().replace('\\', '/');
                collector.names.add(name);
                if (sourceName(name)) try (var stream = Files.newInputStream(file)) { collector.add(name, stream); }
            }
        } else if (sourceName(filename)) {
            collector.names.add(filename);
            try (var stream = Files.newInputStream(input)) { collector.add(input.getFileName().toString(), stream); }
        } else if (filename.endsWith(".tar") || filename.endsWith(".tar.gz") || filename.endsWith(".tgz")) {
            try (InputStream file = Files.newInputStream(input);
                 InputStream compressed = filename.endsWith(".tar") ? file : new GZIPInputStream(file);
                 var tar = new TarArchiveInputStream(compressed)) {
                org.apache.commons.compress.archivers.tar.TarArchiveEntry entry;
                while ((entry = tar.getNextEntry()) != null) {
                    if (!entry.isFile() || entry.isSymbolicLink() || entry.isLink() || !include(entry.getName())) continue;
                    collector.names.add(clean(entry.getName()));
                    if (sourceName(entry.getName())) collector.add(entry.getName(), tar);
                }
            }
        } else if (filename.endsWith(".jar") || filename.endsWith(".zip") || filename.endsWith(".war") || filename.endsWith(".whl")) {
            try (var archive = new ZipFile(input.toFile())) {
                var entries = archive.entries();
                while (entries.hasMoreElements()) {
                    var entry = entries.nextElement();
                    if (entry.isDirectory() || !include(entry.getName())) continue;
                    collector.names.add(clean(entry.getName()));
                    if (sourceName(entry.getName())) try (var stream = archive.getInputStream(entry)) { collector.add(entry.getName(), stream); }
                }
            }
        }
        return collector.contents();
    }

    private static String clean(String name) throws IOException {
        name = name.replace('\\', '/');
        while (name.startsWith("./")) name = name.substring(2);
        if (name.startsWith("/") || List.of(name.split("/")).contains("..")) throw new IOException("Invalid archive member path: " + name);
        return name;
    }

    private static final class Collector {
        private final List<Unit> units = new ArrayList<>();
        private final Set<String> names = new HashSet<>();
        private final Set<String> sources = new HashSet<>();
        private long total;
        void add(String name, InputStream stream) throws IOException {
            name = clean(name);
            if (!include(name)) return;
            if (!sources.add(name)) throw new IOException("Duplicate source member: " + name);
            byte[] bytes = stream.readNBytes(MAX_FILE + 1);
            total += bytes.length;
            if (bytes.length > MAX_FILE || total > MAX_PACKAGE) throw new IOException("Source size limit exceeded at " + name);
            Language language = language(name);
            Charset charset = StandardCharsets.UTF_8;
            int offset = bytes.length >= 3 && bytes[0] == (byte)0xef && bytes[1] == (byte)0xbb && bytes[2] == (byte)0xbf ? 3 : 0;
            if (language == Language.PYTHON) {
                String header = new String(bytes, StandardCharsets.ISO_8859_1).lines().limit(2).reduce("", (a,b) -> a + "\n" + b);
                var encoding = ENCODING.matcher(header);
                if (encoding.find()) {
                    String encodingName = encoding.group(1).replace('_', '-');
                    if (encodingName.equalsIgnoreCase("utf-8-sig")) encodingName = "UTF-8";
                    if (encodingName.equalsIgnoreCase("latin-1")) encodingName = "ISO-8859-1";
                    try { charset = Charset.forName(encodingName); }
                    catch (IllegalArgumentException exception) { throw new IOException("Unsupported Python source encoding in " + name, exception); }
                }
            }
            try {
                String text = charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes, offset, bytes.length - offset)).toString();
                units.add(new Unit(name, language, text));
            } catch (java.nio.charset.CharacterCodingException exception) {
                throw new IOException("Invalid source encoding in " + name, exception);
            }
        }
        Contents contents() {
            var roots = new HashSet<String>();
            for (String name : names) {
                for (String manifest : List.of("pyproject.toml", "setup.py", "setup.cfg", "PKG-INFO")) {
                    if (name.endsWith("/" + manifest)) roots.add(name.substring(0, name.length() - manifest.length()));
                }
            }
            var pythonUnits = units.stream().filter(unit -> unit.language == Language.PYTHON).toList();
            String sourceRoot = roots.stream().filter(prefix -> pythonUnits.stream()
                    .allMatch(unit -> unit.name.startsWith(prefix)))
                    .min(Comparator.comparingInt(String::length)).orElse("");
            var modules = new HashSet<String>();
            for (Unit unit : units) {
                if (unit.language != Language.PYTHON) continue;
                String path = unit.name.substring(sourceRoot.length());
                if (path.startsWith("src/")) path = path.substring(4);
                String top = path.split("/")[0];
                if (top.endsWith(".py")) top = top.substring(0, top.length() - 3);
                if (!top.equals("__init__") && !top.contains("-")) modules.add(top);
            }
            units.sort(Comparator.comparing(Unit::name));
            return new Contents(List.copyOf(units), Set.copyOf(modules));
        }
    }
}
