package io.sbomble.corpus;

import java.util.Objects;

/**
 * A verdict that the reader rejected the document: what went wrong, and what the reader said about
 * this document in particular.
 *
 * @param failure what went wrong, the class of the exception where one was thrown
 * @param message what the reader said about this document, empty if it said nothing
 */
public record Rejected(String failure, String message) implements Verdict {

    public Rejected {
        Objects.requireNonNull(failure, "a rejection has a failure");
        Objects.requireNonNull(message, "a rejection has a message, empty if the reader gave none");
    }

    /** The failure and the message as one line, which is how a reader states a rejection. */
    public String reason() {
        return message.isEmpty() ? failure : failure + ": " + message;
    }

    @Override
    public boolean accepted() {
        return false;
    }
}
