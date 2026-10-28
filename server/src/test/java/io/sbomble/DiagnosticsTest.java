/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Diagnostic;
import io.sbomble.model.Diagnostics;
import io.sbomble.model.DomainModel;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the carrier the parsers report their decisions to: {@link Diagnostic} and
 * {@link Diagnostics}, and the collector a {@link DomainModel} holds for the document it represents.
 *
 * <p>The assertions are on the level and the code of a diagnostic and never on its message, so that the
 * wording of a message stays free to change.</p>
 *
 * @author jens dietrich
 */
public class DiagnosticsTest {

    @Test
    public void testADiagnosticSaysWhatHappenedAndWhereItHappened() {
        Diagnostic diagnostic = new Diagnostic(Diagnostic.Level.GUESSED, "license.id.deprecated",
                "GPL-2.0 was read as GPL-2.0-only", "pkg:maven/g/a@1", "/components/0/licenses/0");
        assertEquals(Diagnostic.Level.GUESSED, diagnostic.getLevel());
        assertEquals("license.id.deprecated", diagnostic.getCode());
        assertEquals("pkg:maven/g/a@1", diagnostic.getSubjectId());
        assertEquals("/components/0/licenses/0", diagnostic.getPointer());
    }

    /** A decision that belongs to no single entry and no single place in the document. */
    @Test
    public void testASubjectAndAPointerAreOptional() {
        Diagnostic diagnostic = new Diagnostic(Diagnostic.Level.DROPPED, "document.field.dropped",
                "compositions has no place in the model");
        assertNull(diagnostic.getSubjectId());
        assertNull(diagnostic.getPointer());
    }

    /**
     * A diagnostic without a level says nothing, one without a code cannot be counted, and one without a
     * message cannot be read. None of the three is worth carrying.
     */
    @Test
    public void testADiagnosticWithoutALevelACodeOrAMessageIsRejected() {
        assertThrows(IllegalArgumentException.class, () ->
                new Diagnostic(null, "a.code", "a message"));
        assertThrows(IllegalArgumentException.class, () ->
                new Diagnostic(Diagnostic.Level.DROPPED, null, "a message"));
        assertThrows(IllegalArgumentException.class, () ->
                new Diagnostic(Diagnostic.Level.DROPPED, "  ", "a message"));
        assertThrows(IllegalArgumentException.class, () ->
                new Diagnostic(Diagnostic.Level.DROPPED, "a.code", " "));
    }

    @Test
    public void testDiagnosticsAreKeptInTheOrderTheyWereReported() {
        Diagnostics diagnostics = new Diagnostics();
        diagnostics.report(new Diagnostic(Diagnostic.Level.DROPPED, "first", "a message"));
        diagnostics.report(new Diagnostic(Diagnostic.Level.RECOVERED, "second", "a message"));
        diagnostics.report(new Diagnostic(Diagnostic.Level.GUESSED, "third", "a message"));

        List<Diagnostic> reported = diagnostics.getDiagnostics();
        assertEquals(3, reported.size());
        assertEquals("first", reported.get(0).getCode());
        assertEquals("second", reported.get(1).getCode());
        assertEquals("third", reported.get(2).getCode());
    }

    /** The level is not part of the key: one code reported at two levels is counted once. */
    @Test
    public void testTheCountIsKeyedOnTheCodeAlone() {
        Diagnostics diagnostics = new Diagnostics();
        diagnostics.report(new Diagnostic(Diagnostic.Level.RECOVERED, "license.id.conformed", "one"));
        diagnostics.report(new Diagnostic(Diagnostic.Level.GUESSED, "license.id.conformed", "two"));
        diagnostics.report(new Diagnostic(Diagnostic.Level.DROPPED, "relationship.type.unmapped", "three"));

        Map<String,Integer> counts = diagnostics.countByCode();
        assertEquals(2, counts.size());
        assertEquals(Integer.valueOf(2), counts.get("license.id.conformed"));
        assertEquals(Integer.valueOf(1), counts.get("relationship.type.unmapped"));
    }

    /**
     * Once a document is loaded and being read, nothing may add to what the import decided about it.
     */
    @Test
    public void testAClosedCollectorAcceptsNothingFurther() {
        Diagnostics diagnostics = new Diagnostics();
        diagnostics.report(new Diagnostic(Diagnostic.Level.DROPPED, "a.code", "a message"));
        assertFalse(diagnostics.isClosed());

        diagnostics.close();
        assertTrue(diagnostics.isClosed());
        assertThrows(IllegalStateException.class, () ->
                diagnostics.report(new Diagnostic(Diagnostic.Level.DROPPED, "b.code", "a message")));
        assertEquals(1, diagnostics.getDiagnostics().size());
    }

    /** A model that decided nothing reports nothing: absence of a diagnostic is what READ looks like. */
    @Test
    public void testAModelReportsNothingUntilSomethingIsDecided() {
        assertTrue(new DomainModel().getDiagnostics().isEmpty());
    }

    /**
     * A reference to a component the document does not declare is resolved to a placeholder component,
     * which keeps the relationship. The identity is the one the reference gave, so this is RECOVERED and
     * not a guess.
     */
    @Test
    public void testResolvingAnUndeclaredReferenceIsReported() {
        DomainModel model = new DomainModel();
        model.importComponent("pkg:maven/g/declared@1");
        model.resolveComponent("pkg:maven/g/undeclared@2");

        List<Diagnostic> reported = model.getDiagnostics();
        assertEquals(1, reported.size());
        assertEquals("component.placeholder", reported.get(0).getCode());
        assertEquals(Diagnostic.Level.RECOVERED, reported.get(0).getLevel());
        assertEquals("pkg:maven/g/undeclared@2", reported.get(0).getSubjectId());
    }

    /** A reference to a component the document declares is not a decision, so it is not reported. */
    @Test
    public void testResolvingADeclaredReferenceIsNotReported() {
        DomainModel model = new DomainModel();
        model.importComponent("pkg:maven/g/declared@1");
        model.resolveComponent("pkg:maven/g/declared@1");

        assertTrue(model.getDiagnostics().isEmpty());
    }
}
