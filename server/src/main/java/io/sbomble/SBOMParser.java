/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Sbom;
import io.sbomble.model.Scopes;
import io.sbomble.sbom.CycloneDXParser;
import io.sbomble.sbom.CycloneDXXmlConverter;
import io.sbomble.sbom.Locations;
import io.sbomble.sbom.SBOMParseException;
import io.sbomble.sbom.SbomFormat;
import io.sbomble.sbom.SpdxParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Imports an SBOM into a domain model. The format of a document is detected from its content, the actual
 * work is delegated to {@link CycloneDXParser} and {@link SpdxParser}.
 *
 * <p>A {@link DomainModel} represents one document, so a new model is used for every document that is
 * imported -- importing a second document into a model that already has one is rejected.</p>
 *
 * <p>Where each part of a document was written is read along with it and handed to the format specific
 * parser as a {@link Locations} index, so that every node of the model records the lines of the entry it
 * was imported from. The index belongs to one import and is dropped when it is done -- what is kept are
 * the locations the nodes carry.</p>
 *
 * @author jens dietrich
 */
public class SBOMParser {

    /** The logger used by the SBOM parsing module, including the format specific parsers. */
    public static final Logger LOGGER = LoggerFactory.getLogger(SBOMParser.class);

    private static final int SNIFF_LENGTH = 4096;

    private final ObjectMapper mapper = new ObjectMapper();
    private final CycloneDXParser cycloneDXParser = new CycloneDXParser();
    private final SpdxParser spdxParser = new SpdxParser();

    /** Imports an SBOM from a file. */
    public Sbom parse(Path file, DomainModel model) throws SBOMParseException {
        LOGGER.info("parsing SBOM {}", file);
        try {
            return parse(Files.readAllBytes(file), file.getFileName().toString(), model);
        } catch (IOException x) {
            LOGGER.error("cannot read SBOM {}", file, x);
            throw new SBOMParseException("cannot read SBOM " + file, x);
        }
    }

    /** Imports an SBOM from a stream. The stream is fully read, but not closed. */
    public Sbom parse(InputStream input, String source, DomainModel model) throws SBOMParseException {
        try {
            return parse(readAll(input), source, model);
        } catch (IOException x) {
            LOGGER.error("cannot read SBOM {}", source, x);
            throw new SBOMParseException("cannot read SBOM " + source, x);
        }
    }

    /** Imports an SBOM from the content of a document. */
    public Sbom parse(byte[] content, String source, DomainModel model) throws SBOMParseException {
        if (content == null || content.length == 0) {
            throw new SBOMParseException("the SBOM " + source + " is empty");
        }
        SbomFormat format = detectFormat(content);
        LOGGER.info("SBOM {} was detected as {} ({})", source, format.getFormat(), format.getEncoding());
        Sbom sbom;
        // where the parts of this document were written, filled in while it is read
        Locations locations = new Locations();
        switch (format) {
            case CYCLONEDX_JSON:
                sbom = cycloneDXParser.parse(readJson(content, source, locations), source, model, locations);
                break;
            case SPDX_JSON:
                sbom = spdxParser.parse(readJson(content, source, locations), source, model, locations);
                break;
            case CYCLONEDX_XML:
                sbom = cycloneDXParser.parse(
                        CycloneDXXmlConverter.convert(
                                CycloneDXXmlConverter.parseXml(new ByteArrayInputStream(content)),
                                locations),
                        source, model, locations);
                break;
            case SPDX_TAG_VALUE:
                throw new SBOMParseException("the SPDX tag-value serialisation is not supported, "
                        + "convert " + source + " to the JSON serialisation first");
            default:
                throw new SBOMParseException("the format of " + source + " is not recognised, supported "
                        + "formats are CycloneDX (JSON, XML) and SPDX (JSON)");
        }
        sbom.setProperty(Sbom.SHA256, sha256(content));
        LOGGER.info("the layout of {} was recovered for {} elements of the document", source,
                Integer.valueOf(locations.size()));
        // the rules that need the whole graph, once every component and every edge is imported
        Scopes.apply(model, sbom.getRoot());
        model.setSbom(sbom);
        return sbom;
    }

    /**
     * The SHA-256 of a document, as lower case hex. It is computed over the bytes as they were read --
     * the file on disk, or what was uploaded -- so it identifies the document itself and not what was
     * made of it.
     */
    private static String sha256(byte[] content) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(content);
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException x) {
            // SHA-256 is part of every Java runtime, this cannot happen -- and if it does, the document is
            // still perfectly usable, it just has no checksum
            LOGGER.error("SHA-256 is not available, the SBOM is imported without a checksum", x);
            return null;
        }
    }

    /** Detects the format of an SBOM document from its content. */
    public SbomFormat detectFormat(byte[] content) {
        String prefix = prefix(content);
        String trimmed = prefix.trim();
        if (trimmed.startsWith("{")) {
            if (trimmed.contains("\"spdxVersion\"") || trimmed.contains("\"SPDXID\"")
                || trimmed.contains("\"spdxId\"")) {
                return SbomFormat.SPDX_JSON;
            }
            if (trimmed.contains("\"bomFormat\"") || trimmed.contains("\"specVersion\"")
                || trimmed.contains("cyclonedx")) {
                return SbomFormat.CYCLONEDX_JSON;
            }
            // fall back to a full parse, the marker may be beyond the part of the document inspected
            try {
                JsonNode document = mapper.readTree(content);
                if (document.has("spdxVersion") || document.has("SPDXID")) {
                    return SbomFormat.SPDX_JSON;
                }
                if (document.has("bomFormat") || document.has("specVersion")) {
                    return SbomFormat.CYCLONEDX_JSON;
                }
            } catch (IOException x) {
                LOGGER.error("cannot parse the document as JSON", x);
            }
            return SbomFormat.UNKNOWN;
        }
        if (trimmed.startsWith("<")) {
            if (trimmed.contains("<bom") || trimmed.contains("cyclonedx.org")) {
                return SbomFormat.CYCLONEDX_XML;
            }
            return SbomFormat.UNKNOWN;
        }
        if (trimmed.contains("SPDXVersion:") || trimmed.contains("SPDXID:")) {
            return SbomFormat.SPDX_TAG_VALUE;
        }
        return SbomFormat.UNKNOWN;
    }

    /**
     * Reads a JSON document, recording where each part of it was written. This is
     * {@link com.fasterxml.jackson.databind.ObjectMapper#readTree(byte[])} with the positions of the
     * streaming parser kept rather than dropped, see {@link Locations#readJson}.
     */
    private JsonNode readJson(byte[] content, String source, Locations locations) throws SBOMParseException {
        try {
            return Locations.readJson(mapper, content, locations);
        } catch (IOException x) {
            LOGGER.error("cannot parse {} as JSON", source, x);
            throw new SBOMParseException("cannot parse " + source + " as JSON", x);
        }
    }

    private String prefix(byte[] content) {
        int length = Math.min(content.length, SNIFF_LENGTH);
        return new String(content, 0, length, StandardCharsets.UTF_8);
    }

    private byte[] readAll(InputStream input) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = input.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }
}
