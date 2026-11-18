package io.sbomble.spi;

import io.sbomble.model.Sbom;

import java.util.Map;

/**
 * Analyses an SBOM.
 *
 * <p>An analysis is configured by a form: it states the options it takes as a json schema, and the
 * server asks it to analyse the SBOM with the values a client filled in. It returns findings, and the
 * markdown report is rendered from them.</p>
 *
 * <p>Unlike a {@link DataProvider}, an analysis is given the SBOM to read. That is the one place where a
 * service meets the domain model of the server rather than the SPI alone -- an analysis of components,
 * licenses and the dependency graph cannot be written without it.</p>
 *
 * <p>An analysis is addressed by its {@link #id()}, which the server uses as a path segment. An id must
 * therefore not contain a slash: an encoded one is rejected by the servlet container before the server
 * sees it, so such an analysis would be listed and never reachable. The default id, the class name, is
 * always safe.</p>
 *
 * @author jens dietrich
 */
public interface Analysis extends Service {

    /**
     * The options this analysis takes, as a <a href="https://json-schema.org/">json schema</a>. The
     * schema is the contract for {@link #analyse(Sbom, Map)}: a client builds its form from it, and the
     * keys and types it declares are the keys and types of the map the analysis is asked with.
     *
     * @return the schema, stringified
     */
    String getFormSchema();

    /**
     * What this analysis finds in an SBOM.
     *
     * <p>The server passes a {@link io.sbomble.model.SbomCopy}: a copy of its model, not the model
     * itself. Read it, do not change it, and do not keep it: the next document replaces it.</p>
     *
     * @param sbom the SBOM to analyse, a copy of what the server read
     * @param form the filled in form, keyed as {@link #getFormSchema()} declares. A value is a string, a
     *             boolean, a number, a list or a map
     * @return what it found
     * @throws ServiceUnavailableException if the service is not available
     */
    Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException;

    /**
     * A result as markdown: the summary, then a table per kind of finding.
     *
     * @param result what an analysis found
     * @return the summary and the tables, in markdown
     */
    default String report(Result result) {
        return Reports.markdown(result);
    }

    /**
     * The report of this analysis over an SBOM, in markdown. An analysis overrides this to write its own
     * markdown around the tables, calling {@link #report(Result)} for the tables themselves.
     *
     * @param sbom the SBOM to analyse, a copy of what the server read
     * @param form the filled in form, keyed as {@link #getFormSchema()} declares
     * @return the report, in markdown
     * @throws ServiceUnavailableException if the service is not available
     */
    default String getAnalysisReport(Sbom sbom, Map<String,Object> form)
            throws ServiceUnavailableException {
        return report(analyse(sbom, form));
    }

}
