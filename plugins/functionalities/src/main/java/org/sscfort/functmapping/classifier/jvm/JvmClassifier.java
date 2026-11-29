package org.sscfort.functmapping.classifier.jvm;

import org.sscfort.functmapping.classifier.FunctionalityCategory;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import org.sscfort.functmapping.classifier.CallsiteEvidence;
import org.sscfort.functmapping.classifier.internal.CallsitePatterns;
import org.sscfort.functmapping.classifier.internal.PackageSources;
import static org.sscfort.functmapping.classifier.internal.Findings.ordered;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

/**
 * Static standard-library callsite analysis of JVM bytecode.
 * Analysed package code is never executed. Findings identify potential functionality in included code, not runtime reachability or package purpose.
 * Instances are safe to reuse concurrently; all per-analysis state is local.
 */
public final class JvmClassifier {
    private static final int MAX_CLASS_BYTES = 32 * 1024 * 1024;
    private static final CallsitePatterns PATTERNS = new CallsitePatterns("/org/sscfort/functmapping/classifier/jvm/jdk-callsite-patterns.tsv");
    private final int targetJavaVersion;

    public JvmClassifier() {
        this(Runtime.version().feature());
    }

    /** Selects the effective variant of multi-release archives; JDK symbols come from the host runtime. */
    public JvmClassifier(int targetJavaVersion) {
        if (targetJavaVersion < 8) throw new IllegalArgumentException("Target Java version must be at least 8");
        this.targetJavaVersion = targetJavaVersion;
    }

    /**
     * Analyses JVM .class/.jar/.zip/.war artifacts or class directories. A POM has no callsites.
     * Returns an immutable, deterministically ordered set, with one record per callsite/category.
     * Nested dependency archives are not traversed.
     *
     * @param packageFile the package artifact ("package" itself is a Java keyword)
     * @throws UncheckedIOException if an input cannot be read or a classfile is malformed
     * @throws IllegalArgumentException if the input format is unsupported
     */
    public Set<FunctionalityMapping> analyse(File packageFile) {
        Objects.requireNonNull(packageFile, "packageFile");
        Path path = packageFile.toPath();
        try {
            if (!Files.exists(path)) throw new IOException("Input does not exist: " + path);
            if (Files.isDirectory(path)) {
                List<ClassEntry> entries = PackageSources.directoryFiles(path).stream()
                            .filter(p -> p.toString().endsWith(".class"))
                            .filter(p -> !path.relativize(p).toString().replace(File.separatorChar, '/').startsWith("META-INF/versions/"))
                            .sorted().map(p -> new ClassEntry(path.relativize(p).toString().replace(File.separatorChar, '/'),
                                    () -> readClass(Files.newInputStream(p)))).toList();
                return analyseEntries(entries);
            }
            if (!Files.isRegularFile(path)) throw new IOException("Input is not a regular file: " + path);
            String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
            if (name.endsWith(".pom")) return Set.of();
            if (name.endsWith(".class")) {
                return analyseEntries(List.of(new ClassEntry(path.getFileName().toString(),
                        () -> readClass(Files.newInputStream(path)))));
            }
            if (!(name.endsWith(".jar") || name.endsWith(".zip") || name.endsWith(".war"))) {
                throw new IllegalArgumentException("Expected a JVM .class/.jar/.zip/.war artifact or class directory: " + path);
            }
            try (var archive = new ZipFile(packageFile)) {
                return analyseEntries(archiveEntries(archive));
            }
        } catch (IOException exception) {
            throw new UncheckedIOException("Cannot analyse " + path + ": " + exception.getMessage(), exception);
        }
    }

    private record VersionedEntry(ZipEntry entry, int version) {}
    @FunctionalInterface private interface Bytes { byte[] read() throws IOException; }
    private record ClassEntry(String name, Bytes bytes) {}

    private List<ClassEntry> archiveEntries(ZipFile archive) throws IOException {
        boolean multiRelease = false;
        ZipEntry manifest = archive.getEntry("META-INF/MANIFEST.MF");
        if (manifest != null) {
            try (var input = archive.getInputStream(manifest)) {
                multiRelease = "true".equalsIgnoreCase(new Manifest(input).getMainAttributes().getValue("Multi-Release"));
            }
        }
        Map<String, VersionedEntry> selected = new LinkedHashMap<>();
        var entries = archive.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            String logical = entry.getName();
            if (entry.isDirectory() || !logical.endsWith(".class")) continue;
            int version = 0;
            if (logical.startsWith("META-INF/versions/")) {
                if (!multiRelease) continue;
                String suffix = logical.substring("META-INF/versions/".length());
                int slash = suffix.indexOf('/');
                if (slash < 0) continue;
                try { version = Integer.parseInt(suffix.substring(0, slash)); }
                catch (NumberFormatException exception) { continue; }
                if (version < 9 || version > targetJavaVersion) continue;
                logical = suffix.substring(slash + 1);
            }
            VersionedEntry old = selected.get(logical);
            if (old != null && old.version == version) throw new IOException("Duplicate class entry: " + entry.getName());
            if (old == null || version > old.version) selected.put(logical, new VersionedEntry(entry, version));
        }
        return selected.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .map(e -> new ClassEntry(e.getValue().entry.getName(),
                        () -> readClass(archive.getInputStream(e.getValue().entry)))).toList();
    }

    private static byte[] readClass(InputStream input) throws IOException {
        try (input) {
            byte[] bytes = input.readNBytes(MAX_CLASS_BYTES + 1);
            if (bytes.length > MAX_CLASS_BYTES) throw new IOException("Class entry exceeds 32 MiB");
            return bytes;
        }
    }

    private Set<FunctionalityMapping> analyseEntries(List<ClassEntry> entries) throws IOException {
        ClassHierarchy hierarchy = new ClassHierarchy();
        for (ClassEntry entry : entries) {
            try { hierarchy.add(entry.bytes.read()); }
            catch (IllegalArgumentException | IndexOutOfBoundsException exception) {
                throw new IOException("Invalid class " + entry.name, exception);
            }
        }
        Set<FunctionalityMapping> findings = new LinkedHashSet<>();
        for (ClassEntry entry : entries) {
            try {
                ClassNode type = new ClassNode(Opcodes.ASM9);
                new ClassReader(entry.bytes.read()).accept(type, ClassReader.SKIP_FRAMES);
                for (MethodNode method : type.methods) analyseMethod(entry, type, method, hierarchy, findings);
            } catch (IllegalArgumentException | IndexOutOfBoundsException exception) {
                throw new IOException("Invalid class " + entry.name, exception);
            }
        }
        return ordered(findings);
    }

    private void analyseMethod(ClassEntry entry, ClassNode type, MethodNode method, ClassHierarchy hierarchy,
                               Set<FunctionalityMapping> findings) throws IOException {
        Frame<BasicValue>[] frames = null;
        boolean framesAttempted = false;
        int line = -1;
        int ordinal = 0;
        for (int index = 0; index < method.instructions.size(); index++) {
            AbstractInsnNode instruction = method.instructions.get(index);
            if (instruction instanceof LineNumberNode number) line = number.line;
            if (instruction.getOpcode() < 0) continue;
            ordinal++;
            if (instruction instanceof MethodInsnNode call) {
                emitMatches(call.owner, call.name, call.desc, "callsite", entry, type, method,
                        line, ordinal, hierarchy, findings);
                if (call.owner.equals("java/io/RandomAccessFile") && call.name.equals("<init>")
                        && Type.getArgumentTypes(call.desc).length == 2
                        && Type.getArgumentTypes(call.desc)[1].equals(Type.getType(String.class))) {
                    if (!framesAttempted) {
                        framesAttempted = true;
                        try { frames = ConstantStrings.frames(type.name, method); }
                        catch (AnalyzerException exception) { /* Unknown mode: retain only independent operation matches. */ }
                    }
                    String mode = frames == null ? null : ConstantStrings.stackString(frames[index], 0);
                    if (Set.of("r", "rw", "rws", "rwd").contains(mode == null ? "" : mode)) {
                        String detail = "Constant open mode " + code(mode) + " permits file-content reads; it does not prove an actual content read.";
                        emit(FunctionalityCategory.FILESYSTEM_READ, detail, call.owner, call.name, call.desc,
                                "callsite", entry, type, method, line, ordinal, findings);
                        if (!mode.equals("r")) {
                            emit(FunctionalityCategory.FILESYSTEM_WRITE, "Constant open mode " + code(mode)
                                    + " permits writing and can create a file; runtime success is not established.",
                                    call.owner, call.name, call.desc, "callsite", entry, type, method, line, ordinal, findings);
                        }
                    }
                }
            } else if (instruction instanceof InvokeDynamicInsnNode dynamic
                    && dynamic.bsm.getOwner().equals("java/lang/invoke/LambdaMetafactory")
                    && Set.of("metafactory", "altMetafactory").contains(dynamic.bsm.getName())
                    && dynamic.bsmArgs.length > 1 && dynamic.bsmArgs[1] instanceof Handle implementation
                    && implementation.getTag() >= Opcodes.H_INVOKEVIRTUAL
                    && implementation.getTag() <= Opcodes.H_INVOKEINTERFACE) {
                emitMatches(implementation.getOwner(), implementation.getName(), implementation.getDesc(),
                        "method-reference target (invokedynamic)", entry, type, method, line, ordinal, hierarchy, findings);
            }
        }
    }

    private void emitMatches(String owner, String name, String descriptor, String kind, ClassEntry entry,
                             ClassNode type, MethodNode method, int line, int ordinal, ClassHierarchy hierarchy,
                             Set<FunctionalityMapping> findings) throws IOException {
        Set<CallsitePatterns.Match> matches = new LinkedHashSet<>();
        List<String> platformOwners = hierarchy.platformOwners(owner, name, descriptor);
        // Prefer the specific API (e.g. FileReader.read) before a generic inherited Reader.read.
        for (String platformOwner : platformOwners) {
            List<CallsitePatterns.Match> ownerMatches = PATTERNS.match(platformOwner, name, descriptor);
            for (var match : ownerMatches) {
                if (matches.stream().noneMatch(m -> m.category() == match.category())) {
                    matches.add(match);
                    String resolution = platformOwner.equals(owner) ? ""
                            : " Symbolic target " + code(owner.replace('/', '.') + "::" + name)
                                    + " resolves to inherited JDK API " + code(platformOwner.replace('/', '.') + "::" + name) + ".";
                    emit(match.category(), match.detail() + resolution, platformOwner, name, descriptor,
                            kind, entry, type, method, line, ordinal, findings);
                }
            }
        }
    }

    private static void emit(FunctionalityCategory category, String detail, String owner, String name,
                             String descriptor, String kind, ClassEntry entry, ClassNode type, MethodNode method,
                             int line, int ordinal, Set<FunctionalityMapping> findings) {
        String location = " in class entry " + code(entry.name) + ", instruction " + ordinal
                + (line < 0 ? " (source line unavailable)" : ", line " + line);
        String reason = category.label() + " " + kind + " " + code(owner.replace('/', '.') + "::" + name)
                + " (descriptor " + code(descriptor) + ") found in "
                + code(type.name.replace('/', '.') + "::" + method.name) + " (descriptor " + code(method.desc) + ")"
                + location + ". " + detail;
        findings.add(new FunctionalityMapping(category, reason, new CallsiteEvidence("JVM",
                owner.replace('/', '.') + "::" + name, type.name.replace('/', '.') + "::" + method.name,
                entry.name, line < 0 ? null : line, null, ordinal, kind, descriptor, method.desc, null, detail, null)));
    }

    private static String code(String value) {
        int longest = 0;
        int current = 0;
        for (char character : value.toCharArray()) {
            current = character == '`' ? current + 1 : 0;
            longest = Math.max(longest, current);
        }
        String delimiter = "`".repeat(longest + 1);
        String normalized = value.replace('\n', ' ').replace('\r', ' ');
        String padding = normalized.startsWith("`") || normalized.endsWith("`") ? " " : "";
        return delimiter + padding + normalized + padding + delimiter;
    }
}
