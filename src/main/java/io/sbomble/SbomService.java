/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.CurrentSbom;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Index;
import io.sbomble.model.Sbom;
import io.sbomble.sbom.SBOMParseException;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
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
 * @author jens dietrich
 */
@Service
public class SbomService {

    private final SBOMParser parser = new SBOMParser();
    private final Indexer indexer = new Indexer();

    private DomainModel model = new DomainModel();
    private Index index = indexer.index(model);

    public SbomService() {
        CurrentSbom.set(index);
    }

    /** Imports an SBOM from a file, replacing the SBOM that was loaded before. */
    public synchronized Sbom load(Path file) throws SBOMParseException {
        DomainModel imported = new DomainModel();
        Sbom sbom = parser.parse(file, imported);
        replace(imported);
        return sbom;
    }

    /** Imports an SBOM from a stream, replacing the SBOM that was loaded before. */
    public synchronized Sbom load(InputStream input, String source) throws SBOMParseException, IOException {
        DomainModel imported = new DomainModel();
        Sbom sbom = parser.parse(input, source, imported);
        replace(imported);
        return sbom;
    }

    /** Imports an SBOM from a document, replacing the SBOM that was loaded before. */
    public synchronized Sbom load(byte[] content, String source) throws SBOMParseException {
        DomainModel imported = new DomainModel();
        Sbom sbom = parser.parse(content, source, imported);
        replace(imported);
        return sbom;
    }

    /** Removes the SBOM that is currently loaded. */
    public synchronized void clear() {
        replace(new DomainModel());
    }

    private void replace(DomainModel imported) {
        model = imported;
        index = indexer.index(imported);
        // the data providers of io.sbomble.spi.sbom answer from the document, and the service loader
        // constructs them, so this is how they are told which document is loaded, see CurrentSbom
        CurrentSbom.set(index);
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
