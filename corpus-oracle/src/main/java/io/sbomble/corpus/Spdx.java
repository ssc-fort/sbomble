package io.sbomble.corpus;

import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.jacksonstore.MultiFormatStore;
import org.spdx.library.SpdxModelFactory;
import org.spdx.library.model.v2.SpdxDocument;
import org.spdx.storage.simple.InMemSpdxStore;

import java.io.InputStream;
import java.nio.file.Files;
import java.util.List;

/**
 * An SPDX document as the reference implementation reads it: the document, and the store it was read
 * into, because the elements of a document are asked of the store rather than of the document.
 *
 * <p>Reading throws rather than answering with a failure, because what a document was rejected for is
 * itself a finding: the acceptance pass groups the documents by the class and the message of that
 * failure. A caller comparing readings catches it and compares nothing.</p>
 *
 * @param store    the store the document was read into
 * @param document the document itself
 */
public record Spdx(MultiFormatStore store, SpdxDocument document) {

    static {
        // the license list inside the jar rather than spdx.org, so that reading never reaches the
        // network
        System.setProperty("org.spdx.useJARLicenseInfoOnly", "true");
        SpdxModelFactory.init();
    }

    /** The document at this path, read by java-spdx-library through its Jackson store. */
    public static Spdx of(Document document) throws Exception {
        try (InputStream in = Files.newInputStream(document.path())) {
            MultiFormatStore store =
                    new MultiFormatStore(new InMemSpdxStore(), MultiFormatStore.Format.JSON);
            return new Spdx(store, store.deSerialize(in, false));
        }
    }

    /** The elements of one kind the document holds, by the name the store knows that kind under. */
    public <T> List<T> elements(String kind, Class<T> type) throws InvalidSPDXAnalysisException {
        return SpdxModelFactory.getSpdxObjects(store, null, kind, document.getDocumentUri(), null)
                .map(type::cast)
                .toList();
    }
}
