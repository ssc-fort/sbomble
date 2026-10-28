/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.Objects;

/**
 * A decision a parser made while reading a document: what the document said, and what the model holds
 * instead.
 *
 * <p>A document is repaired, guessed at and dropped from as it is read, and without a record of it the
 * model cannot say which of its values the document actually stated. A diagnostic is that record. It is
 * provenance and not a log message: it names the entry it is about ({@link #getSubjectId()}) and the
 * place in the document it came from ({@link #getPointer()}), so that a reader of a node can be told why
 * the node holds what it holds.</p>
 *
 * <p>{@link Level#READ} is not reported. The absence of a diagnostic for a subject means the document's
 * value was read unchanged -- see {@link DomainModel#getDiagnostics()}.</p>
 *
 * @author jens dietrich
 */
public final class Diagnostic {

    /**
     * What happened to a value on its way into the model.
     *
     * <p>The line between {@link #RECOVERED} and {@link #GUESSED} is whether the rule that produced the
     * value could have gone another way. Recovered values are safe to aggregate over, guessed ones are
     * not.</p>
     */
    public enum Level {

        /** The model holds the document's value, unchanged. Not reported, see {@link Diagnostic}. */
        READ,

        /** The model holds a value derived by a stated rule that could not have gone another way. */
        RECOVERED,

        /** The model holds a value chosen among several readings the document admitted. */
        GUESSED,

        /** The document stated something the model has no place for, and it was not imported. */
        DROPPED
    }

    private final Level level;
    private final String code;
    private final String message;
    private final String subjectId;
    private final String pointer;

    /**
     * @param level what happened, never null
     * @param code the kind of decision, lower case and dot separated, {@code <subject>.<what>[.<detail>]},
     *        never null or blank
     * @param message what the document said and what the model holds, never null or blank
     * @param subjectId the bom-ref or SPDX id as the document wrote it, null where the decision belongs
     *        to no single entry
     * @param pointer a JSON Pointer into the document as parsed, null where the decision belongs to no
     *        single place
     * @throws IllegalArgumentException if the level, the code or the message is missing
     */
    public Diagnostic(Level level, String code, String message, String subjectId, String pointer) {
        if (level == null) {
            throw new IllegalArgumentException("a diagnostic without a level says nothing");
        }
        if (isBlank(code)) {
            throw new IllegalArgumentException("a diagnostic without a code cannot be counted, level "
                    + level);
        }
        if (isBlank(message)) {
            throw new IllegalArgumentException("a diagnostic without a message cannot be read, code "
                    + code);
        }
        this.level = level;
        this.code = code;
        this.message = message;
        this.subjectId = subjectId;
        this.pointer = pointer;
    }

    /** A diagnostic that belongs to no single entry and no single place in the document. */
    public Diagnostic(Level level, String code, String message) {
        this(level, code, message, null, null);
    }

    public Level getLevel() {
        return level;
    }

    /** The kind of decision, as a code that is compared for equality and never parsed. */
    public String getCode() {
        return code;
    }

    /** What the document said and what the model holds, for a reader. Not something to assert on. */
    public String getMessage() {
        return message;
    }

    /**
     * The id of the entry this decision was about, as the document wrote it, or null.
     *
     * <p>This is per listing and not per component: a document that lists one purl twice has two subject
     * ids, so that "this entry's license was repaired" is not read as "this package's license was
     * repaired".</p>
     */
    public String getSubjectId() {
        return subjectId;
    }

    /**
     * A JSON Pointer into the document as parsed, such as
     * {@code /components/3/licenses/0/license/id}, or null.
     *
     * <p>The pointer is relative to the document; {@link Sbom#getSource()} is what makes it absolute.
     * For a CycloneDX document in the XML serialisation it addresses the converted JSON view and not the
     * file as written, so it may name a field the XML never wrote, and an index in it is not stable
     * across documents.</p>
     */
    public String getPointer() {
        return pointer;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof Diagnostic)) {
            return false;
        }
        Diagnostic that = (Diagnostic) other;
        return level == that.level
                && code.equals(that.code)
                && message.equals(that.message)
                && Objects.equals(subjectId, that.subjectId)
                && Objects.equals(pointer, that.pointer);
    }

    @Override
    public int hashCode() {
        return Objects.hash(level, code, message, subjectId, pointer);
    }

    @Override
    public String toString() {
        StringBuilder text = new StringBuilder(level.toString()).append(' ').append(code);
        if (subjectId != null) {
            text.append(" of ").append(subjectId);
        }
        if (pointer != null) {
            text.append(" at ").append(pointer);
        }
        return text.append(": ").append(message).toString();
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
