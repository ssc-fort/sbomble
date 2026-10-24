package io.sbomble.corpus.licenses;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LicenseOracleTest {

    private static LicenseValue expression(String text) {
        return new LicenseValue(Field.CDX_EXPRESSION, text);
    }

    private static LicenseValue name(String text) {
        return new LicenseValue(Field.CDX_LICENSE_NAME, text);
    }

    @Test
    void readsAnIdentifierAndAnExpression() {
        assertEquals(List.of("MIT"), LicenseOracle.read(expression("MIT")));
        assertEquals(List.of("MIT", "Apache-2.0"), LicenseOracle.read(expression("MIT OR Apache-2.0")));
    }

    @Test
    void readsNothingWhereNothingIsAsserted() {
        assertEquals(List.of(), LicenseOracle.read(expression("NOASSERTION")));
        assertEquals(List.of(), LicenseOracle.read(expression("NONE")));
        assertEquals(List.of(), LicenseOracle.read(expression("")));
        assertEquals(List.of(), LicenseOracle.read(name("")));
    }

    /** A field that holds one license holds one license, whatever the grammar would make of it. */
    @Test
    void readsANameWhole() {
        assertEquals(List.of("COMMON DEVELOPMENT AND DISTRIBUTION LICENSE"),
                LicenseOracle.read(name("COMMON DEVELOPMENT AND DISTRIBUTION LICENSE")));
        assertEquals(List.of("PSF or ZPL"), LicenseOracle.read(name("PSF or ZPL")));
    }

    @Test
    void readsANameTheDictionaryKnows() {
        assertEquals(List.of("Apache-2.0"), LicenseOracle.read(name("Apache 2.0")));
        assertEquals(List.of("MIT"), LicenseOracle.read(name("The MIT License")));
    }

    @Test
    void holdsWhatTheGrammarReads() {
        assertEquals(List.of(), LicenseOracle.unlisted(expression("MIT")));
        assertEquals(List.of(), LicenseOracle.unlisted(expression("MIT OR Apache-2.0")));
    }

    @Test
    void holdsWhatTheDictionaryRepairs() {
        assertEquals(List.of(), LicenseOracle.unlisted(name("Apache 2.0")));
        assertEquals(List.of(), LicenseOracle.unlisted(name("The Apache License, Version 2.0")));
    }

    @Test
    void holdsAnIdentifierTheListDeprecates() {
        assertEquals(List.of(), LicenseOracle.unlisted(expression("GPL-2.0")));
    }

    @Test
    void holdsALicenseWithAnExceptionAndWithAnyLaterVersion() {
        assertEquals(List.of(), LicenseOracle.unlisted(expression("Apache-2.0 WITH LLVM-exception")));
        assertEquals(List.of(), LicenseOracle.unlisted(expression("LGPL-2.1+")));
    }

    /**
     * The reference implementation draws a license from the list and does not draw the exception it is
     * granted under from the list of those, so an exception no specification knows is read as a license.
     */
    @Test
    void holdsALicenseWhoseExceptionIsNotOneOfTheList() {
        assertEquals(List.of(), LicenseOracle.unlisted(expression("GPL-2.0-only WITH NotAnException")));
    }

    /** A license the document defines itself is an operand of the grammar, and names no gap to fill. */
    @Test
    void holdsALicenseTheDocumentDefines() {
        assertEquals(List.of(), LicenseOracle.unlisted(expression("LicenseRef-custom")));
    }

    @Test
    void doesNotHoldANameNothingMaps() {
        assertEquals(List.of("The Apache Software License, Version 2.0"),
                LicenseOracle.unlisted(name("The Apache Software License, Version 2.0")));
        assertEquals(List.of("Bouncy Castle Licence"), LicenseOracle.unlisted(name("Bouncy Castle Licence")));
    }

    @Test
    void doesNotHoldOnlyTheOperandItCannot() {
        assertEquals(List.of("SomeProprietaryThing"),
                LicenseOracle.unlisted(expression("MIT OR SomeProprietaryThing")));
    }

    @Test
    void repairsALicenseWhereTheDocumentWroteIt() {
        assertEquals("Apache-2.0 AND MIT", LicenseOracle.repaired("Apache 2.0 AND MIT License"));
        assertEquals("Apache-2.0", LicenseOracle.repaired("The Apache License, Version 2.0"));
    }

    /** An identifier written into the value is not read again as a license to repair. */
    @Test
    void repairsALicenseOnce() {
        assertEquals("GPL-2.0-only AND GPL-2.0-only AND Bouncy Castle Licence",
                LicenseOracle.repaired("GPL-2.0 AND GPL-2.0-only AND Bouncy Castle Licence"));
    }

    @Test
    void repairsNothingWhereTheSpecificationAlreadyReadsTheValue() {
        assertEquals("(MIT OR Apache-2.0) AND ISC",
                LicenseOracle.repaired("(MIT OR Apache-2.0) AND ISC"));
        assertEquals("MIT", LicenseOracle.repaired("MIT"));
    }

    @Test
    void leavesWhatItCannotRepair() {
        assertEquals("Bouncy Castle Licence", LicenseOracle.repaired("Bouncy Castle Licence"));
    }

    @Test
    void readsBackARepairedExpression() {
        assertTrue(LicenseOracle.readsBack("Apache 2.0 AND MIT License"));
        assertTrue(LicenseOracle.readsBack("The Apache License, Version 2.0"));
        assertTrue(LicenseOracle.readsBack("NOASSERTION"));
    }

    /** NOASSERTION is what a field says instead of an expression, not an operand of one. */
    @Test
    void doesNotReadBackAnExpressionTheDocumentWroteWrong() {
        assertFalse(LicenseOracle.readsBack("Apache-2.0 AND NOASSERTION"));
        assertFalse(LicenseOracle.readsBack("MIT AND AND ISC"));
    }

    @Test
    void doesNotReadBackALicenseTheListDoesNotHold() {
        assertFalse(LicenseOracle.readsBack("Bouncy Castle Licence"));
    }

    @Test
    void bucketsAnIdentifierWrittenAsOne() {
        assertEquals(Bucket.CONFORMS_AS_WRITTEN,
                LicenseOracle.bucket(new LicenseValue(Field.CDX_LICENSE_ID, "MIT")));
    }

    @Test
    void bucketsANameTheDictionaryRepairs() {
        assertEquals(Bucket.REPAIRED, LicenseOracle.bucket(name("Apache 2.0")));
    }

    @Test
    void bucketsAnExpressionTheDocumentWroteWrong() {
        assertEquals(Bucket.REPAIRED_INVALID_EXPRESSION,
                LicenseOracle.bucket(expression("Apache-2.0 AND NOASSERTION")));
    }

    @Test
    void bucketsWhatTheListDoesNotHold() {
        assertEquals(Bucket.NOT_ON_THE_LIST, LicenseOracle.bucket(name("Bouncy Castle Licence")));
    }

    @Test
    void bucketsAnExpressionWrittenAsOne() {
        assertEquals(Bucket.CONFORMS_AS_WRITTEN, LicenseOracle.bucket(expression("MIT OR Apache-2.0")));
    }

    @Test
    void bucketsAValueThatRecordsNothing() {
        assertEquals(Bucket.RECORDS_NOTHING, LicenseOracle.bucket(expression("NOASSERTION")));
        assertEquals(Bucket.RECORDS_NOTHING, LicenseOracle.bucket(name("")));
    }
}
