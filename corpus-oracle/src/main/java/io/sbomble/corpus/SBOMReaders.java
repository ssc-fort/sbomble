package io.sbomble.corpus;

import io.sbomble.SBOMParser;
import io.sbomble.model.DomainModel;
import org.cyclonedx.parsers.JsonParser;
import org.spdx.jacksonstore.MultiFormatStore;
import org.spdx.library.SpdxModelFactory;
import org.spdx.storage.simple.InMemSpdxStore;

import java.io.InputStream;
import java.nio.file.Files;

/** The two readers of a document: the reference implementation of its standard, and sbomble. */
public final class SBOMReaders {

    private static final int MESSAGE_LIMIT = 200;

    static {
        // the license list inside the jar rather than spdx.org, so that reading never reaches the
        // network 
        System.setProperty("org.spdx.useJARLicenseInfoOnly", "true");
        SpdxModelFactory.init();
    }

    private SBOMReaders() {
    }

    /**
     * Reference implementation's decision on a document. What that
     * implementation accepts is what the specification says is a document.
     */
    public static Verdict oracle(Document document) {
        try {
            return switch (document.standard()) {
                case CYCLONE_DX -> cycloneDx(document);
                case SPDX -> spdx(document);
            };
        } catch (Throwable cause) {
            return rejection(cause);
        }
    }

    /**
     * What sbomble made of the document.
     *
     * <p>Every failure is caught, including {@link Error}: one document of the corpus is a 40.7 GB
     * truncated file, and reading it exhausts the heap rather than raising an exception.</p>
     */
    public static Verdict sbomble(Document document) {
        try {
            return new SBOMParser().parse(document.path(), new DomainModel()) == null
                    ? new Rejected("no document", "")
                    : new Accepted();
        } catch (Throwable cause) {
            return rejection(cause);
        }
    }

    /** cyclonedx-core-java. The corpus names every document .json, so only JSON is read. */
    private static Verdict cycloneDx(Document document) throws Exception {
        return new JsonParser().parse(document.path().toFile()) == null
                ? new Rejected("no document", "")
                : new Accepted();
    }

    /** java-spdx-library through the Jackson store, which is how an SPDX JSON document is read. */
    private static Verdict spdx(Document document) throws Exception {
        try (InputStream in = Files.newInputStream(document.path())) {
            MultiFormatStore store =
                    new MultiFormatStore(new InMemSpdxStore(), MultiFormatStore.Format.JSON);
            return store.deSerialize(in, false) == null ? new Rejected("no document", "") : new Accepted();
        }
    }

    /** The rejection a failure makes: its class, and what it said about this document. */
    private static Rejected rejection(Throwable cause) {
        return new Rejected(cause.getClass().getSimpleName(), message(cause));
    }

    /** What the reader said about this document, as one line, cut to what a report can hold. */
    private static String message(Throwable cause) {
        String message = cause.getMessage();
        String text = message == null ? "" : message.replaceAll("\\s+", " ").trim();
        return text.length() > MESSAGE_LIMIT ? text.substring(0, MESSAGE_LIMIT) : text;
    }
}
