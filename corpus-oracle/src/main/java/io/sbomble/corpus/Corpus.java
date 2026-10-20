package io.sbomble.corpus;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

/** The corpus on disk. */
public final class Corpus {

    private Corpus() {
    }

    /**
     * Every document under the root, in order. A file whose name does not say what wrote it
     * is not a document that belongs to the corpus and is left out.
     */
    public static List<Document> documents(Path root) throws IOException {
        try (Stream<Path> walk = Files.walk(root)) {
            return walk.filter(Files::isRegularFile)
                    .sorted()
                    .map(Document::of)
                    .flatMap(Optional::stream)
                    .toList();
        }
    }
}
