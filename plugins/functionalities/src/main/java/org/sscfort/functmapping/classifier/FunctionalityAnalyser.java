package org.sscfort.functmapping.classifier;

import org.sscfort.functmapping.classifier.internal.PackageSources;
import org.sscfort.functmapping.classifier.jvm.JvmClassifier;
import org.sscfort.functmapping.classifier.npm.NpmClassifier;
import org.sscfort.functmapping.classifier.py.PyClassifier;
import static org.sscfort.functmapping.classifier.internal.Findings.ordered;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/** Routes JVM, npm/JavaScript, and Python package members to their classifiers without executing input code.
 * Instances are safe to reuse concurrently; findings describe potential functionality, not reachability.
 */
public final class FunctionalityAnalyser {
    private final JvmClassifier jvm;
    private final NpmClassifier npm = new NpmClassifier();
    private final PyClassifier py = new PyClassifier();

    public FunctionalityAnalyser() {
        this(Runtime.version().feature());
    }

    /** Selects effective JVM multi-release archive variants; JDK symbols come from the host runtime. */
    public FunctionalityAnalyser(int targetJavaVersion) {
        jvm = new JvmClassifier(targetJavaVersion);
    }

    /**
     * Analyses JVM artifacts, Python/JavaScript sources, .whl/.tar/.tar.gz/.tgz packages, or directories.
     * Mixed inputs are routed to every relevant backend. Source members are read once per input.
     * Returns immutable, deterministically ordered callsite findings. Nested archives are not traversed.
     * @throws UncheckedIOException if an input cannot be read or parsed
     * @throws IllegalArgumentException if the input format is unsupported
     */
    public Set<FunctionalityMapping> analyse(File packageFile) {
        Objects.requireNonNull(packageFile, "packageFile");
        var path = packageFile.toPath();
        try {
            if (!Files.exists(path)) throw new IOException("Input does not exist: " + path);
            boolean directory = Files.isDirectory(path);
            if (!directory && !Files.isRegularFile(path)) throw new IOException("Input is not a regular file: " + path);
            String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
            boolean source = PackageSources.sourceName(name) || PackageSources.sourceArchive(name);
            if (!directory && !source && !(name.endsWith(".class") || name.endsWith(".jar")
                    || name.endsWith(".zip") || name.endsWith(".war") || name.endsWith(".pom"))) {
                throw new IllegalArgumentException("Expected a JVM artifact, Python/JavaScript source, .whl/.tar/.tar.gz/.tgz package, or directory: " + path);
            }
            var contents = PackageSources.read(path);
            var findings = new LinkedHashSet<FunctionalityMapping>();
            findings.addAll(py.analyseSources(contents));
            findings.addAll(npm.analyseSources(contents));
            if (directory || !source) findings.addAll(jvm.analyse(packageFile));
            return ordered(findings);
        } catch (IOException exception) {
            throw new UncheckedIOException("Cannot analyse " + path + ": " + exception.getMessage(), exception);
        }
    }

    /** Optional CLI: one artifact argument, Markdown findings on stdout. */
    public static void main(String[] args) {
        if (args.length != 1) throw new IllegalArgumentException("Usage: java -jar functionality-classifier.jar <artifact-or-class-directory>");
        var mappings = new FunctionalityAnalyser().analyse(new File(args[0]));
        if (mappings.isEmpty()) {
            System.out.println("No supported standard-library callsite patterns found; other functionalities remain unassessed.");
            return;
        }
        FunctionalityCategory previous = null;
        for (var mapping : mappings) {
            if (mapping.category() != previous) {
                if (previous != null) System.out.println();
                System.out.println("## " + mapping.category().label());
                previous = mapping.category();
            }
            System.out.println("- " + mapping.reason());
        }
    }
}
