package io.sbomble.spi;

import io.sbomble.model.Sbom;

import java.util.Map;

/**
 * Analyses an SBOM.
 *
 * <p>An analysis is configured by a form: it states the options it takes as a json schema, and the
 * server asks for the report with the SBOM and the values a client filled in. The report is markdown, so
 * an analysis decides how its findings read rather than fitting them into a structure the spi
 * prescribes.</p>
 *
 * <p>Unlike a {@link DataProvider}, an analysis is given the SBOM to read. That is the one place where a
 * service meets the domain model of the server rather than the SPI alone -- an analysis of components,
 * licenses and the dependency graph cannot be written without it.</p>
 *
 * @author jens dietrich
 */
public interface Analysis extends Service {

    /**
     * The options this analysis takes, as a <a href="https://json-schema.org/">json schema</a>. The
     * schema is the contract for {@link #getAnalysisReport(Map)}: a client builds its form from it, and
     * the keys and types it declares are the keys and types of the map the report is asked for with.
     *
     * @return the schema, stringified
     */
    String getFormSchema();

    /**
     * Analyses an SBOM and reports what it found.
     *
     * <p>The SBOM is the server's own model and is not a copy: read it, do not change it, and do not keep
     * it -- the next document replaces it, and the server may be importing one while this runs.</p>
     *
     * @param sbom the SBOM to analyse, as the server read it
     * @param form the filled in form, keyed as {@link #getFormSchema()} declares. A value is a string, a
     *             boolean, a number, a list or a map
     * @return the report, in markdown
     * @throws ServiceUnavailableException if the service is not available
     */
    String getAnalysisReport(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException;

}
