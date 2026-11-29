/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.Finding;
import io.sbomble.spi.Result;
import io.sbomble.spi.Severity;
import io.sbomble.spi.Version;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * An analysis for the tests of the analysis endpoints, found by the service loader through
 * <code>src/test/resources/META-INF/services</code> -- which is how a plugin is found, so the endpoints
 * are tested against an analysis that arrived the way a real one does.
 *
 * <p>It finds what it was given: the document it ran over, and one finding per key of the form, so a
 * test can see that both reached it.</p>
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
    public Result analyse(Sbom sbom, Map<String,Object> form) {
        List<Finding> findings = new ArrayList<>();
        findings.add(new Finding(List.of(), "document", sbom.getSource(), Map.of(), List.of(),
                Severity.INFO));
        for (Map.Entry<String,Object> option : form.entrySet()) {
            findings.add(new Finding(List.of(), "option", option.getKey(),
                    Map.of("value", String.valueOf(option.getValue())), List.of(), null));
        }
        return new Result(form.size() + " options", findings);
    }
}
