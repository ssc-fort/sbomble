/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.sbom.SbomFormat;
import io.sbomble.spi.Context;
import io.sbomble.spi.Document;
import io.sbomble.spi.Service;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Services;
import io.sbomble.spi.sbom.SbomComponentDataProvider;
import io.sbomble.spi.sbom.SbomLicenseDataProvider;
import io.sbomble.spi.sbom.SbomVulnerabilityDataProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Builds the services the server uses, once, when it starts.
 *
 * <p>Doing it here rather than on the first request is deliberate: which services are in use is something
 * an operator wants to read in the log at startup, especially when some of them were dropped into a
 * directory rather than shipped with the server. A jar that does not work says so before anyone clicks
 * anything, see {@link Services}.</p>
 *
 * @author jens dietrich
 */
@Configuration
public class ServiceConfiguration {

    public static final Logger LOGGER = LoggerFactory.getLogger(ServiceConfiguration.class);

    /** The prefix a setting of a service is configured under, e.g. sbomble.service.osv.apiKey. */
    static final String SETTING_PREFIX = "sbomble.service.";

    /**
     * The services in use: the providers that read the loaded document, which are part of the server and
     * are given the model, followed by whatever the service loader finds on the classpath.
     */
    @Bean(destroyMethod = "close")
    public Services services(SbomService sbom, SbombleProperties properties, Environment environment) {
        List<Service> builtIn = List.of(
                new SbomComponentDataProvider(sbom::getIndex),
                new SbomLicenseDataProvider(sbom::getIndex),
                new SbomVulnerabilityDataProvider(sbom::getIndex));
        return Services.load(id -> new ServerContext(id, sbom, properties, environment), builtIn);
    }

    /**
     * What a service is given: its own settings, the document that is loaded, and a directory of its own.
     * One of these belongs to one service -- the id it reported is what its settings and its directory
     * are named after.
     */
    static final class ServerContext implements Context {

        private final String id;
        private final SbomService sbom;
        private final SbombleProperties properties;
        private final Environment environment;

        ServerContext(String id, SbomService sbom, SbombleProperties properties,
                      Environment environment) {
            this.id = id;
            this.sbom = sbom;
            this.properties = properties;
            this.environment = environment;
        }

        @Override
        public Optional<String> setting(String key) {
            if (key == null || key.trim().isEmpty()) {
                return Optional.empty();
            }
            String value = environment.getProperty(SETTING_PREFIX + id + "." + key.trim());
            return value == null || value.isEmpty() ? Optional.empty() : Optional.of(value);
        }

        /**
         * The document that is loaded, read when it is asked for. What comes back is a snapshot: a
         * service is asked about a node on one thread while a document may be being imported on another,
         * and this way it never sees half of an import.
         */
        @Override
        public Optional<Document> document() {
            byte[] content = sbom.getDocument();
            if (content == null) {
                return Optional.empty();
            }
            String encoding = sbom.getDocumentEncoding();
            String mediaType = SbomFormat.CYCLONEDX_XML.getEncoding().equals(encoding)
                    ? "application/xml" : "application/json";
            String name = sbom.getSbom() == null ? "sbom" : sbom.getSbom().getSource();
            return Optional.of(new Document(name == null ? "sbom" : name, mediaType, content));
        }

        @Override
        public Path workingDirectory() throws ServiceUnavailableException {
            // the id is what the server knows the service by, and it is written into a path here, so
            // anything that is not plainly a name is replaced rather than followed
            StringBuilder directory = new StringBuilder();
            for (char c : id.toLowerCase(Locale.ROOT).toCharArray()) {
                directory.append(Character.isLetterOrDigit(c) || c == '-' || c == '_' ? c : '_');
            }
            Path path = Path.of(properties.getWorkingDirectory()).resolve(directory.toString());
            try {
                Files.createDirectories(path);
                return path;
            }
            catch (IOException x) {
                throw new ServiceUnavailableException("the service " + id + " cannot be given a working "
                        + "directory at " + path + ": " + x.getMessage(), x);
            }
        }
    }
}
