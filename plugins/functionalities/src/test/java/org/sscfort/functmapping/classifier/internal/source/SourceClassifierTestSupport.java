package org.sscfort.functmapping.classifier.internal.source;

import org.sscfort.functmapping.classifier.FunctionalityCategory;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.io.TempDir;

/** Shared temporary-source and archive construction for focused callsite tests. */
public abstract class SourceClassifierTestSupport {
    @TempDir protected Path temporary;
    protected abstract Set<FunctionalityMapping> analyseFile(File file);

    protected Set<FunctionalityMapping> analyse(String name, String text) throws IOException {
        Path file = temporary.resolve(name);
        Files.writeString(file, text);
        return analyseFile(file.toFile());
    }
    protected Path directory(Map<String, String> files) throws IOException {
        Path root = Files.createTempDirectory(temporary, "package-");
        for (var item : files.entrySet()) {
            Path path = root.resolve(item.getKey());
            Files.createDirectories(path.getParent());
            Files.writeString(path, item.getValue());
        }
        return root;
    }
    protected Set<FunctionalityCategory> categories(Set<FunctionalityMapping> result) {
        return result.stream().map(FunctionalityMapping::category).collect(java.util.stream.Collectors.toSet());
    }
    protected Path archive(String extension, Map<String, String> members) throws IOException {
        Path file = temporary.resolve("example" + extension);
        if (extension.equals(".zip") || extension.equals(".whl")) {
            try (var zip = new ZipOutputStream(Files.newOutputStream(file))) {
                for (var member : members.entrySet()) {
                    zip.putNextEntry(new ZipEntry(member.getKey()));
                    zip.write(member.getValue().getBytes(StandardCharsets.UTF_8));
                    zip.closeEntry();
                }
            }
        } else {
            try (var output = Files.newOutputStream(file);
                 var compression = extension.equals(".tar") ? output : new GZIPOutputStream(output);
                 var tar = new TarArchiveOutputStream(compression)) {
                tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX);
                for (var member : members.entrySet()) {
                    byte[] bytes = member.getValue().getBytes(StandardCharsets.UTF_8);
                    var entry = new TarArchiveEntry(member.getKey());
                    entry.setSize(bytes.length);
                    tar.putArchiveEntry(entry);
                    tar.write(bytes);
                    tar.closeArchiveEntry();
                }
            }
        }
        return file;
    }
}
