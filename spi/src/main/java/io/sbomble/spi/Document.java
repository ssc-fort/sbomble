/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * The SBOM document a service is being asked about, as it arrived at the server.
 *
 * <p>This is the document itself, not the model sbomble built from it: a service that wants to read
 * something sbomble does not represent, or wants to parse the document its own way, can. A service that
 * only needs the id it was called with -- which is most of them, since an id is a purl, a CVE or a
 * license name and means the same thing everywhere -- can ignore it.</p>
 *
 * @param name the name the document arrived under, e.g. a file name. Never null, but not a path and not
 *             to be trusted as one: it can come from an upload.
 * @param mediaType how the document is serialised, <code>application/json</code> or
 *                  <code>application/xml</code>
 * @param content the bytes of the document. The array belongs to the caller and is not shared.
 *
 * @author jens dietrich
 */
public record Document(String name, String mediaType, byte[] content) {

    public Document {
        Objects.requireNonNull(name, "a document has a name");
        Objects.requireNonNull(mediaType, "a document has a media type");
        Objects.requireNonNull(content, "a document has content");
        content = content.clone();
    }

    /** The bytes of the document. A copy: what the server holds cannot be changed through this. */
    @Override
    public byte[] content() {
        return content.clone();
    }

    /** The document as text, read as UTF-8. */
    public String text() {
        return new String(content, StandardCharsets.UTF_8);
    }

    /** How large the document is, in bytes, without copying it. */
    public int size() {
        return content.length;
    }
}
