package io.sbomble.corpus.licenses;

/** What became of a license value. */
public enum Bucket {

    RECORDS_NOTHING("records-nothing"),
    CONFORMS_AS_WRITTEN("conforms-as-written"),
    REPAIRED("repaired"),
    REPAIRED_INVALID_EXPRESSION("repaired-invalid-expression"),
    NOT_ON_THE_LIST("not-on-the-list");

    private final String label;

    Bucket(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
