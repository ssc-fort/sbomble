package io.sbomble.corpus.licenses;

/**
 * A field a document states the licensing of a component in, and whether the standard says it holds a
 * license expression. Where it does, sbomble reads it with the grammar; where it does not, the value is
 * one license, whatever it is written like.
 */
public enum Field {

    CDX_LICENSE_ID("cdx license.id", false),
    CDX_LICENSE_NAME("cdx license.name", false),
    CDX_EXPRESSION("cdx expression", true),
    SPDX_LICENSE_CONCLUDED("spdx licenseConcluded", true),
    SPDX_LICENSE_DECLARED("spdx licenseDeclared", true);

    private final String label;
    private final boolean expression;

    Field(String label, boolean expression) {
        this.label = label;
        this.expression = expression;
    }

    public String label() {
        return label;
    }

    public boolean expression() {
        return expression;
    }
}
