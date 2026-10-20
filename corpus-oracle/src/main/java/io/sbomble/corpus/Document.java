package io.sbomble.corpus;

import java.nio.file.Path;
import java.util.Optional;

/**
 * One document of the corpus. Documents are named {@code <standard>#<tool>#<repository>.json}, so
 * what a document claims to be is read from its name and not from its contents.
 *
 * @param path       file path
 * @param standard   the standard it claims to follow
 * @param tool       the tool that wrote it
 * @param repository the program the sbom represents
 */
public record Document(Path path, Standard standard, String tool, String repository) {

    /** The document the file is, or empty if its name does not have corpus shape. */
    public static Optional<Document> of(Path path) {
        String name = path.getFileName().toString();
        if (!name.endsWith(".json")) {
            return Optional.empty();
        }
        String[] parts = name.substring(0, name.length() - ".json".length()).split("#", 3);
        if (parts.length != 3) {
            return Optional.empty();
        }
        return Standard.fromToken(parts[0])
                .map(standard -> new Document(path, standard, parts[1], parts[2]));
    }
}
