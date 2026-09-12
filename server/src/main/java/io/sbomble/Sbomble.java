/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * The sbomble server.
 *
 * <p>Start with <code>java -jar sbomble.jar [sbom-file]</code>. The SBOM given on the command line is
 * imported when the server starts. The server views one SBOM at a time, posting another document to
 * <code>/sbom</code> replaces it.</p>
 *
 * @author jens dietrich
 */
@SpringBootApplication
public class Sbomble {

    public static void main(String[] args) {
        SpringApplication.run(Sbomble.class, args);
    }
}
