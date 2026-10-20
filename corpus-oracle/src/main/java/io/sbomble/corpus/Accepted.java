package io.sbomble.corpus;

/** A verdict that reader accepted document, no additional information kept */
public record Accepted() implements Verdict {

    @Override
    public boolean accepted() {
        return true;
    }
}
