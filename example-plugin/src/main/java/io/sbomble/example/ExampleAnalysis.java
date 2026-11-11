/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.example;

import io.sbomble.model.Component;
import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.Context;
import io.sbomble.spi.Finding;
import io.sbomble.spi.Result;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Severity;
import io.sbomble.spi.Version;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * An example analysis. It reports on the document that is loaded, and exists to show what an analysis
 * plugin is made of: a form, the findings it returns, and a dependency on another service. It also writes
 * markdown of its own around the tables, which an analysis may do.
 *
 * <p>The findings are made up. What is real is the shape: a json schema in, findings out, and a form
 * whose keys are the ones the schema declares.</p>
 *
 * @author jens dietrich
 */
public class ExampleAnalysis implements Analysis {

    /** The options this analysis takes, as a json schema. A client builds its form from this. */
    private static final String FORM_SCHEMA = """
            {
              "$schema": "https://json-schema.org/draft/2020-12/schema",
              "title": "Example analysis",
              "type": "object",
              "properties": {
                "title": {
                  "type": "string",
                  "title": "Report title",
                  "default": "Example analysis"
                },
                "includeTests": {
                  "type": "boolean",
                  "title": "Include test dependencies",
                  "default": false
                },
                "severityThreshold": {
                  "type": "number",
                  "title": "Report vulnerabilities at or above this severity",
                  "minimum": 0,
                  "maximum": 10,
                  "default": 7
                }
              },
              "required": ["title"]
            }
            """;

    private Context context;

    @Override
    public void init(Context context) throws ServiceUnavailableException {
        this.context = context;
        if ("false".equalsIgnoreCase(context.setting("enabled").orElse("true"))) {
            throw new ServiceUnavailableException("switched off by its configuration");
        }
    }

    @Override
    public void close() {}

    @Override
    public void available() throws ServiceUnavailableException {}

    @Override
    public String id() {
        return "dummy-analysis";
    }

    @Override
    public String name() {
        return "Example Analysis Plugin";
    }

    @Override
    public String about() {
        return "An example analysis. It makes its findings up, and is here to show what an analysis "
                + "plugin looks like and that one loaded from the extensions directory is offered like "
                + "any other.";
    }

    @Override
    public Version getVersion() {
        return new Version(1, 0, 0);
    }

    /**
     * This analysis reads what the example component data provider provides, so it says so: without that
     * provider there is nothing for it to report on, and the server leaves it out rather than offering an
     * analysis that cannot work.
     */
    @Override
    public Map<String,Predicate<Version>> getDependencies() {
        return Map.of("dummy-comp", version -> version.major() == 1);
    }

    @Override
    public String getFormSchema() {
        return FORM_SCHEMA;
    }

    @Override
    public Result analyse(Sbom sbom, Map<String,Object> form) throws ServiceUnavailableException {
        if (context == null) {
            // init is called before anything else, so this only happens to a service someone constructed
            // and used directly, e.g. in a test
            throw new ServiceUnavailableException("this service has not been initialised");
        }
        if (sbom.getRoot() == null) {
            return new Result("the document names no root component, so there is nothing to walk",
                    List.of());
        }
        Map<String,Object> options = options(form);
        boolean includeTests = Boolean.TRUE.equals(options.get("includeTests"));
        String root = sbom.getRoot().getId();
        List<Finding> findings = new ArrayList<>();
        findings.add(new Finding(List.of(root), "direct-dependencies",
                "components the root depends on directly",
                values("count", direct(sbom, includeTests), "tests",
                        includeTests ? "included" : "left out"),
                List.of(), null));
        findings.add(new Finding(List.of(root), "threshold",
                "vulnerabilities would be reported at this severity and above",
                values("threshold", options.get("severityThreshold")), List.of(), Severity.INFO));
        // the document itself is there too, for an analysis that wants what the model does not keep
        context.document().ifPresent(document -> findings.add(new Finding(List.of(), "document",
                "the document as it arrived",
                values("bytes", document.size(), "mediaType", document.mediaType()), List.of(),
                null)));
        return new Result("analysed " + sbom.getSource(), findings);
    }

    /** Pairs as the values of a finding, keeping the order they are written in. */
    private static Map<String,Object> values(Object... pairs) {
        Map<String,Object> values = new LinkedHashMap<>();
        for (int at = 0; at < pairs.length; at += 2) {
            values.put((String) pairs[at], pairs[at + 1]);
        }
        return values;
    }

    /** The report, with the title the form asks for above the tables. */
    @Override
    public String getAnalysisReport(Sbom sbom, Map<String,Object> form)
            throws ServiceUnavailableException {
        return "# " + options(form).get("title") + "\n\n" + report(analyse(sbom, form));
    }

    /** How many components the root depends on directly, counting test dependencies only if asked. */
    private int direct(Sbom sbom, boolean includeTests) {
        int count = 0;
        for (Component dependency : sbom.getRoot().getDependencies()) {
            if (includeTests || !dependency.getCanonicalComponent().isTest()) {
                count++;
            }
        }
        return count;
    }

    /** The form, with the defaults the schema states filled in where the client left a key out. */
    private Map<String,Object> options(Map<String,Object> form) {
        Map<String,Object> options = new LinkedHashMap<>();
        options.put("title", "Example analysis");
        options.put("includeTests", Boolean.FALSE);
        options.put("severityThreshold", Integer.valueOf(7));
        if (form != null) {
            options.putAll(form);
        }
        return options;
    }
}
