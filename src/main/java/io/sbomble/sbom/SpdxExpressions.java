/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import io.sbomble.SBOMParser;
import org.slf4j.Logger;
import org.spdx.core.DefaultModelStore;
import org.spdx.core.ModelCopyManager;
import org.spdx.library.LicenseInfoFactory;
import org.spdx.library.SpdxModelFactory;
import org.spdx.library.model.v2.license.AnyLicenseInfo;
import org.spdx.library.model.v2.license.LicenseException;
import org.spdx.library.model.v2.license.LicenseSet;
import org.spdx.library.model.v2.license.OrLaterOperator;
import org.spdx.library.model.v2.license.SimpleLicensingInfo;
import org.spdx.library.model.v2.license.SpdxNoAssertionLicense;
import org.spdx.library.model.v2.license.SpdxNoneLicense;
import org.spdx.library.model.v2.license.WithExceptionOperator;
import org.spdx.storage.simple.InMemSpdxStore;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Reads an SPDX license expression with the reference implementation, <code>org.spdx</code>'s
 * <a href="https://github.com/spdx/Spdx-Java-Library">java-spdx-library</a>.
 *
 * <p>The grammar an expression is written in is normative -- it is given in SPDX 2.3 and repeated in the
 * SPDX 3.0.1 annex -- and CycloneDX defers to it: the <code>expression</code> field of a license entry
 * says only "a valid SPDX license expression". So an expression that conforms to that grammar is not read
 * by rules of our own but by the implementation the specification's own authors maintain, which knows the
 * license list, the exceptions, operator precedence and the <code>+</code> and <code>WITH</code>
 * operators.</p>
 *
 * <p>This answers for the expressions that conform. Most of what tools write into that field does not --
 * the operands are the names licenses are published under rather than the short-form identifiers the
 * grammar requires -- and those are not this class's business: it says it cannot read them, and
 * {@link LicenseExpressions} falls back to reading them as names.</p>
 *
 * <p>The library is used offline. It downloads the license list from spdx.org on first use unless it is
 * told not to, and an SBOM import that reaches the network is an SBOM import that can hang or fail behind
 * a firewall, so {@link #OFFLINE_PROPERTY} is set before the library is initialised and the copy of the
 * list inside the jar is used instead. That copy is as old as the version of the library.</p>
 *
 * @author jens dietrich
 */
public final class SpdxExpressions {

    private static final Logger LOGGER = SBOMParser.LOGGER;

    /**
     * Makes the library read the license list bundled in its jar instead of downloading it. It is only
     * read before the library is first used, which is why it is set in the initialiser below.
     */
    static final String OFFLINE_PROPERTY = "org.spdx.useJARLicenseInfoOnly";

    /** The document the parsed expressions belong to. Nothing is written, the store is a scratch pad. */
    private static final String DOCUMENT_URI = "https://sbomble.io/spdx/license-expressions";

    /** An expression nests, so reading it recurses. No real expression comes close to this. */
    private static final int MAX_DEPTH = 64;

    private SpdxExpressions() {}

    /**
     * Prepares the library once, on first use. It is a holder class so that this happens under the class
     * initialisation lock rather than under one of ours, and so that a library that cannot be prepared
     * costs one log line rather than an exception per expression.
     */
    private static final class Library {

        static final boolean READY = prepare();

        private static boolean prepare() {
            try {
                // must be set before the library is first used, and never overrides a deployment that
                // asked for something else on the command line
                if (System.getProperty(OFFLINE_PROPERTY) == null) {
                    System.setProperty(OFFLINE_PROPERTY, "true");
                }
                SpdxModelFactory.init();
                try {
                    DefaultModelStore.initialize(new InMemSpdxStore(), DOCUMENT_URI, new ModelCopyManager());
                } catch (RuntimeException alreadyInitialised) {
                    // something else in this JVM got there first, which is fine: the store is only a
                    // scratch pad for the objects a parsed expression is made of
                    LOGGER.debug("the default SPDX model store was already initialised", alreadyInitialised);
                }
                // a parse that works proves the license list is readable, which is what the offline
                // setting above is about
                LicenseInfoFactory.parseSPDXLicenseStringCompatV2("Apache-2.0");
                LOGGER.info("reading SPDX license expressions with java-spdx-library, license list {}",
                        LicenseInfoFactory.getLicenseListVersion());
                return true;
            } catch (Throwable notUsable) {
                // Throwable: a missing or incompatible library fails with an Error, not an Exception, and
                // that must not stop an SBOM from being imported -- expressions are read as names instead
                LOGGER.warn("java-spdx-library is not usable, license expressions are read as names: {}",
                        notUsable.toString());
                return false;
            }
        }
    }

    /**
     * The licenses a conforming expression names, in the order it names them.
     *
     * @param expression the value of a license field
     * @return the licenses, empty if the expression names none (NONE, NOASSERTION); nothing at all if the
     *         expression does not conform to the SPDX grammar and has to be read some other way
     */
    public static Optional<List<String>> licenses(String expression) {
        if (expression == null || expression.trim().isEmpty() || !Library.READY) {
            return Optional.empty();
        }
        AnyLicenseInfo parsed;
        try {
            parsed = LicenseInfoFactory.parseSPDXLicenseStringCompatV2(expression.trim());
        } catch (Exception notAnExpression) {
            // the common case: the field holds the name of a license rather than an expression
            LOGGER.debug("not an SPDX license expression: {} ({})", expression, notAnExpression.toString());
            return Optional.empty();
        }
        if (parsed == null) {
            return Optional.empty();
        }
        List<String> licenses = new ArrayList<>();
        try {
            flatten(parsed, licenses, 0);
        } catch (Exception cannotRead) {
            LOGGER.debug("cannot read the parsed expression {}", expression, cannotRead);
            return Optional.empty();
        }
        if (licenses.isEmpty()) {
            // NONE and NOASSERTION never reach this far, so an expression that parsed but named nothing
            // was not understood the way it was meant -- let it be read as a name instead
            return Optional.empty();
        }
        return Optional.of(licenses);
    }

    /** True if the expression conforms to the SPDX license expression grammar. */
    public static boolean conforms(String expression) {
        return licenses(expression).isPresent();
    }

    /**
     * Collects the licenses of a parsed expression.
     *
     * <p>AND and OR both mean that the licenses on either side are named by the document, and the domain
     * model records which licenses a component is under rather than how they combine, so both are read the
     * same way. An exception stays with the license it applies to: <code>GPL-2.0-only WITH
     * Classpath-exception-2.0</code> is one license, not two.</p>
     */
    private static void flatten(AnyLicenseInfo node, List<String> licenses, int depth) throws Exception {
        if (node == null || depth > MAX_DEPTH) {
            return;
        }
        if (node instanceof LicenseSet) {
            // ConjunctiveLicenseSet (AND) and DisjunctiveLicenseSet (OR)
            for (AnyLicenseInfo member : ((LicenseSet) node).getMembers()) {
                flatten(member, licenses, depth + 1);
            }
            return;
        }
        String license = leaf(node);
        if (license != null && !license.isEmpty()) {
            licenses.add(license);
        }
    }

    /** How a license that is not a set is written, null for the ones that name no license. */
    private static String leaf(AnyLicenseInfo node) throws Exception {
        if (node instanceof SpdxNoneLicense || node instanceof SpdxNoAssertionLicense) {
            return null;
        }
        if (node instanceof SimpleLicensingInfo) {
            // a listed license, or a LicenseRef- the document defines
            return ((SimpleLicensingInfo) node).getLicenseId();
        }
        if (node instanceof OrLaterOperator) {
            SimpleLicensingInfo license = ((OrLaterOperator) node).getLicense();
            return license == null ? null : license.getLicenseId() + "+";
        }
        if (node instanceof WithExceptionOperator) {
            WithExceptionOperator with = (WithExceptionOperator) node;
            String license = leaf(with.getLicense());
            if (license == null) {
                return null;
            }
            LicenseException exception = with.getException();
            return exception == null ? license : license + " WITH " + exception.getLicenseExceptionId();
        }
        // nothing else is part of the grammar; whatever it is, it is written as the library writes it
        String written = node.toString();
        return LicenseExpressions.namesALicense(written) ? written : null;
    }
}
