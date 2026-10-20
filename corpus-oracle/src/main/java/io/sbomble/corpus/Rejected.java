package io.sbomble.corpus;

import java.util.Objects;

/** A verdict that the reader rejected document with a reason  */
public record Rejected(String reason) implements Verdict {

    public Rejected {
        Objects.requireNonNull(reason, "a rejection has a reason");
    }

    @Override
    public boolean accepted() {
        return false;
    }
}
