/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.sbom.SBOMParseException;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Imports the SBOM given on the command line or in the <code>sbomble.sbom</code> property when the server
 * starts.
 *
 * <p>The server views one SBOM at a time. If several documents are given, only the first one is loaded --
 * post another document to <code>/sbom</code> to replace it.</p>
 *
 * @author jens dietrich
 */
@Component
public class SbomLoader implements ApplicationRunner {

    private final SbomService service;
    private final SbombleProperties properties;

    public SbomLoader(SbomService service, SbombleProperties properties) {
        this.service = service;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        List<String> locations = new ArrayList<>();
        if (properties.getSbom() != null && !properties.getSbom().trim().isEmpty()) {
            locations.add(properties.getSbom().trim());
        }
        for (String argument : args.getNonOptionArgs()) {
            if (argument != null && !argument.trim().isEmpty()) {
                locations.add(argument.trim());
            }
        }
        if (locations.isEmpty()) {
            SBOMParser.LOGGER.info("no SBOM was loaded, post an SBOM to /sbom to import one");
            return;
        }
        if (locations.size() > 1) {
            SBOMParser.LOGGER.error("{} SBOMs were given but the server views one SBOM at a time, only {} "
                    + "is loaded", Integer.valueOf(locations.size()), locations.get(0));
        }
        load(Paths.get(locations.get(0)));
    }

    private void load(Path file) {
        if (!Files.isRegularFile(file)) {
            SBOMParser.LOGGER.error("the SBOM {} does not exist, or is not a file", file);
            return;
        }
        try {
            service.load(file);
        } catch (SBOMParseException x) {
            SBOMParser.LOGGER.error("cannot import the SBOM {}", file, x);
        } catch (RuntimeException x) {
            SBOMParser.LOGGER.error("unexpected error importing the SBOM {}", file, x);
        }
    }
}
