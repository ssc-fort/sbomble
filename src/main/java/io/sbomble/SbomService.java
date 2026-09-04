/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.CurrentSbom;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Index;
import io.sbomble.model.Sbom;
import io.sbomble.sbom.SBOMParseException;
import io.sbomble.sbom.SbomFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Owns the domain model and the index of the SBOM that is currently being viewed.
 *
 * <p>The server holds one SBOM at a time: importing a document replaces the one that was loaded before.
 * Every document is parsed into a new {@link DomainModel}, which keeps deduplication scoped to a document
 * -- a duplicated component always means that this document lists a component more than once.</p>
 *
 * <p>A document that cannot be parsed does not affect the SBOM that is currently loaded, the model is only
 * replaced once the import has succeeded.</p>
 *
 * <p>The bytes of the document are kept alongside the model, exactly as they arrived, so that the server
 * can hand back the document it was given, see {@link #getDocument()}. The model is what was made of the
 * document and cannot be turned back into it: a parser normalises, drops what it does not represent, and
 * says nothing about how the file was laid out. Keeping the bytes costs the size of one document -- the
 * server views one at a time.</p>
 *
 * @author jens dietrich
 */
@Service
public class SbomService {

    /** Logs what the server holds: which document was loaded, and when it was let go of. */
    public static final Logger LOGGER = LoggerFactory.getLogger(SbomService.class);

    private final SBOMParser parser = new SBOMParser();
    private final Indexer indexer = new Indexer();

    private DomainModel model = new DomainModel();
    private Index index = indexer.index(model);
    private byte[] document = null;

    public SbomService() {
        CurrentSbom.set(index);
    }

    /** Imports an SBOM from a file, replacing the SBOM that was loaded before. */
    public synchronized Sbom load(Path file) throws SBOMParseException {
        LOGGER.info("loading SBOM {}", file);
        try {
            return load(Files.readAllBytes(file), file.getFileName().toString());
        } catch (IOException x) {
            throw new SBOMParseException("cannot read SBOM " + file, x);
        }
    }

    /** Imports an SBOM from a stream, replacing the SBOM that was loaded before. */
    public synchronized Sbom load(InputStream input, String source) throws SBOMParseException, IOException {
        return load(input.readAllBytes(), source);
    }

    /** Imports an SBOM from a document, replacing the SBOM that was loaded before. */
    public synchronized Sbom load(byte[] content, String source) throws SBOMParseException {
        DomainModel imported = new DomainModel();
        Sbom sbom = parser.parse(content, source, imported);
        // only once the import has succeeded, so that a document that cannot be parsed leaves the
        // document that is loaded, and what the server says about it, as they were
        replace(imported, content);
        return sbom;
    }

    /** Removes the SBOM that is currently loaded. */
    public synchronized void clear() {
        LOGGER.info("the SBOM that was loaded has been removed");
        replace(new DomainModel(), null);
    }

    private void replace(DomainModel imported, byte[] content) {
        model = imported;
        index = indexer.index(imported);
        document = content;
        // the data providers of io.sbomble.spi.sbom answer from the document, and the service loader
        // constructs them, so this is how they are told which document is loaded, see CurrentSbom
        CurrentSbom.set(index);
    }

    /**
     * The document the SBOM that is loaded was imported from, byte for byte as it arrived, null while the
     * server is empty. This is the file the checksums of {@link Sbom#getHashes()} were computed over.
     *
     * @return a copy, so that what the server holds cannot be changed by a caller
     */
    public synchronized byte[] getDocument() {
        return document == null ? null : document.clone();
    }

    /**
     * How the document that is loaded is serialised, e.g. <code>json</code> or <code>xml</code>, null
     * while the server is empty. Detected from the document rather than remembered, so it says what the
     * bytes {@link #getDocument()} returns actually are.
     */
    public synchronized String getDocumentEncoding() {
        if (document == null) {
            return null;
        }
        SbomFormat format = parser.detectFormat(document);
        return format == SbomFormat.UNKNOWN ? null : format.getEncoding();
    }

    public synchronized DomainModel getModel() {
        return model;
    }

    public synchronized Index getIndex() {
        return index;
    }

    /** The SBOM that is currently loaded, null if none has been imported yet. */
    public synchronized Sbom getSbom() {
        return model.getSbom();
    }

    public synchronized boolean isEmpty() {
        return model.isEmpty();
    }
}
