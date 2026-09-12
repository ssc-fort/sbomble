/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import io.sbomble.model.LicenseDictionary;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Reads the license field of an SBOM: it splits an SPDX license expression such as
 * <code>MIT OR Apache-2.0</code> into the licenses it refers to, and it tells a license apart from the
 * things that end up in that field and are not one.
 *
 * <p>Exceptions stay with the license they belong to, i.e. <code>GPL-2.0-only WITH
 * Classpath-exception-2.0</code> is one license.</p>
 *
 * <p>An expression that conforms to the SPDX grammar is read by {@link SpdxExpressions}, which delegates
 * to the reference implementation rather than to rules of ours. The grammar is normative and CycloneDX
 * defers to it, so where a document is right, the specification decides what it says.</p>
 *
 * <p>The field often does not hold an expression at all. Tools write the name a project gave its license
 * into it, and the grammar admits only the short-form identifiers of the SPDX license list as operands, so
 * such a value is not an expression and the reference implementation rejects it -- correctly. It still has
 * to be read, because it is what the documents say: those names contain the words and the punctuation that
 * the SPDX grammar uses as operators, so a name that is read as an expression falls apart into pieces that
 * are not licenses. Three rules prevent that, and every one of them comes from a document in
 * <code>example-sboms</code>:</p>
 *
 * <ul>
 * <li><b>Only the upper case operators separate licenses.</b> The SPDX grammar writes <code>AND</code>
 *     and <code>OR</code> in upper case, so <code>BSD 3-Clause "New" or "Revised" License</code> is one
 *     license -- the lower case "or" is part of the name the license is published under. An expression
 *     that is written in lower case throughout is still read as one, as long as its operands are single
 *     words (<code>mit or apache-2.0</code>), which is what SPDX 3.0.1 permits.</li>
 * <li><b>A version is not a license.</b> <code>The Apache License, Version 2.0</code> arrives as
 *     <code>The Apache License OR  Version 2.0</code>, because the comma of the name was written as an
 *     operator somewhere upstream. "Version 2.0" says which version of the license before it is meant, so
 *     it is joined back to it instead of becoming a license of its own.</li>
 * <li><b>Something without a letter is not a license.</b> <code>--- []</code> -- an empty YAML list that
 *     a tool wrote into the field -- names no license, and nothing is recorded for it.</li>
 * </ul>
 *
 * @author jens dietrich
 */
public final class LicenseExpressions {

    /** The operators of the SPDX grammar, which writes them in upper case. */
    private static final Pattern OPERATORS = Pattern.compile("\\s+(AND|OR)\\s+");

    /** An expression written in lower case, with single words as its operands. */
    private static final Pattern LOWER_CASE_EXPRESSION =
            Pattern.compile("\\S+(\\s+(?i:and|or)\\s+\\S+)+");

    /** An operand that only says which version of the license before it is meant. */
    private static final Pattern VERSION =
            Pattern.compile("(?i)(v|ver|version)\\.?\\s*\\d[\\d.]*|\\d+(\\.\\d+)*");

    private LicenseExpressions() {}

    /**
     * The licenses an expression refers to, in the order it names them.
     *
     * @param expression the value of a license field, an expression or a name
     * @return the licenses, empty for null, NONE, NOASSERTION and for anything that names no license
     */
    public static List<String> split(String expression) {
        List<String> licenses = new ArrayList<>();
        if (expression == null) {
            return licenses;
        }
        String value = LicenseDictionary.unwrap(expression);
        if (value.isEmpty() || isNoAssertion(value)) {
            return licenses;
        }
        // what the specification says, where the document says something the specification recognises
        Optional<List<String>> conforming = SpdxExpressions.licenses(value);
        if (conforming.isPresent()) {
            return conforming.get();
        }
        // and what the document says otherwise, which is usually the name of a license
        String[] operands;
        if (OPERATORS.matcher(value).find()) {
            // parentheses group the operands of an expression, they are not part of a license
            operands = value.replace('(', ' ').replace(')', ' ').split("\\s+(AND|OR)\\s+");
        } else if (LOWER_CASE_EXPRESSION.matcher(value).matches()) {
            operands = value.split("(?i)\\s+(and|or)\\s+");
        } else {
            // not an expression but the name of a license, which is taken as it is written
            operands = new String[] {value};
        }
        for (String operand : operands) {
            String license = LicenseDictionary.unwrap(operand);
            if (license.isEmpty() || isNoAssertion(license)) {
                continue;
            }
            if (VERSION.matcher(license).matches()) {
                // the version of the license before it, separated by a comma that was written as an
                // operator: "The Apache License, Version 2.0"
                if (!licenses.isEmpty()) {
                    int last = licenses.size() - 1;
                    licenses.set(last, licenses.get(last) + ", " + license);
                }
                continue;
            }
            if (namesALicense(license)) {
                licenses.add(license);
            }
        }
        return licenses;
    }

    /**
     * True if the value of a license field is an SPDX license expression, i.e. if it conforms to the
     * grammar the SPDX specification defines and CycloneDX requires. A value that is not one is still
     * read, as the name of a license -- see {@link #split(String)}.
     */
    public static boolean isSpdxLicenseExpression(String expression) {
        if (expression == null) {
            return false;
        }
        String value = LicenseDictionary.unwrap(expression);
        return !value.isEmpty() && SpdxExpressions.conforms(value);
    }

    /**
     * True if a value can name a license at all. A license is named by letters: a value without one is
     * what a tool left behind rather than something a component is licensed under.
     */
    public static boolean namesALicense(String value) {
        if (value == null || isNoAssertion(value)) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isLetter(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    public static boolean isNoAssertion(String value) {
        if (value == null) {
            return true;
        }
        String normalised = value.trim().toUpperCase(Locale.ROOT);
        return normalised.isEmpty() || "NOASSERTION".equals(normalised) || "NONE".equals(normalised);
    }
}
