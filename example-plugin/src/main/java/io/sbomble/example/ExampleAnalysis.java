/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.example;

import io.sbomble.model.Component;
import io.sbomble.model.Sbom;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.Context;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Version;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Predicate;

/**
 * An example analysis. It reports on the document that is loaded, and exists to show what an analysis
 * plugin is made of: the form it states, the report it writes, and the service it declares a dependency
 * on.
 *
 * <p>The findings are made up. What is real is the shape: a json schema in, a markdown report out, and
 * a form whose keys are the ones the schema declares.</p>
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
    public String getAnalysisReport(Sbom sbom, Map<String,Object> form)
            throws ServiceUnavailableException {
        if (context == null) {
            // init is called before anything else, so this only happens to a service someone constructed
            // and used directly, e.g. in a test
            throw new ServiceUnavailableException("this service has not been initialised");
        }
        Map<String,Object> options = options(form);
        boolean includeTests = Boolean.TRUE.equals(options.get("includeTests"));
        StringBuilder report = new StringBuilder();
        report.append("# ").append(options.get("title")).append("\n\n");
        if (sbom == null || sbom.getRoot() == null) {
            report.append("No SBOM is loaded, so there is nothing to analyse.\n");
            return report.toString();
        }
        report.append("Analysed `").append(sbom.getSource()).append("`");
        // the document itself is there too, for an analysis that wants what the model does not keep
        context.document().ifPresent(document -> report.append(", ").append(document.size())
                .append(" bytes of ").append(document.mediaType()));
        report.append(".\n\n## Findings\n\n");
        report.append("- The root component is `").append(sbom.getRoot().getId()).append("`.\n");
        report.append("- It depends directly on ").append(direct(sbom, includeTests))
              .append(" components, test dependencies ")
              .append(includeTests ? "included" : "left out").append(".\n");
        report.append("- Vulnerabilities would be reported at severity ")
              .append(options.get("severityThreshold"))
              .append(" and above, which this analysis makes up rather than finds.\n");
        return report.toString();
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
