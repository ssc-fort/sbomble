/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.Version;

import java.util.Map;

/**
 * An analysis for the tests of the analysis endpoints, found by the service loader through
 * <code>src/test/resources/META-INF/services</code> -- which is how a plugin is found, so the endpoints
 * are tested against an analysis that arrived the way a real one does.
 *
 * <p>The report states what it was given, so a test can see that the SBOM and the form reached it.</p>
 *
 * @author jens dietrich
 */
public class TestAnalysis implements Analysis {

    @Override
    public void available() {}

    @Override
    public String id() {
        return "test-analysis";
    }

    @Override
    public String name() {
        return "Test Analysis";
    }

    @Override
    public String about() {
        return "An analysis that reports what it was asked with.";
    }

    @Override
    public Version getVersion() {
        return new Version(2, 1, 0);
    }

    @Override
    public String getFormSchema() {
        return """
                {"type": "object", "properties": {"depth": {"type": "number"}}}""";
    }

    @Override
    public String getAnalysisReport(Sbom sbom, Map<String,Object> form) {
        return "# Test analysis\n\n- sbom: " + (sbom == null ? "none" : sbom.getSource())
                + "\n- form: " + form + "\n";
    }
}
