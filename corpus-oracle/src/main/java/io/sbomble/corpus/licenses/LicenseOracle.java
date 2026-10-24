package io.sbomble.corpus.licenses;

import io.sbomble.model.LicenseDictionary;
import io.sbomble.sbom.LicenseExpressions;
import io.sbomble.sbom.SpdxExpressions;
import org.spdx.library.SpdxModelFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * What sbomble reads a license value as, and whether the SPDX license list holds it.
 *
 * <p>The reference implementation is the oracle, through {@code SpdxExpressions}: it reads an
 * expression only where every license of it is drawn from the SPDX license list, so asking it to read
 * back what sbomble read is asking whether the specification knows those licenses. A license it does
 * not read is one sbomble recorded under a name of the document's rather than an identifier.</p>
 */
public final class LicenseOracle {

    static {
        System.setProperty("org.spdx.useJARLicenseInfoOnly", "true");
        SpdxModelFactory.init();
    }

    private LicenseOracle() {
    }

    /**
     * The licenses sbomble reads a value as, as the model would know them.
     *
     * <p>A field that holds one license is read whole, as the parsers read it: splitting a name on the
     * operators of the grammar would make two licenses of
     * <code>COMMON DEVELOPMENT AND DISTRIBUTION LICENSE</code>.</p>
     */
    public static List<String> read(LicenseValue value) {
        if (!value.field().expression()) {
            String license = LicenseDictionary.shortName(value.text());
            return LicenseExpressions.namesALicense(license) ? List.of(license) : List.of();
        }
        List<String> licenses = new ArrayList<>();
        for (String part : LicenseExpressions.split(value.text())) {
            String license = LicenseDictionary.shortName(part);
            licenses.add(license == null ? part : license);
        }
        return licenses;
    }

    /** What became of a value: the cases are the enumeration of {@link Bucket}. */
    public static Bucket bucket(LicenseValue value) {
        List<String> licenses = read(value);
        if (licenses.isEmpty()) {
            return Bucket.RECORDS_NOTHING;
        }
        if (!unlisted(value).isEmpty()) {
            return Bucket.NOT_ON_THE_LIST;
        }
        if (!value.field().expression()) {
            // one license, so there is no expression to conform to: either it is written as the
            // identifier the list holds, or the dictionary made it one
            return licenses.get(0).equals(LicenseDictionary.unwrap(value.text()))
                    ? Bucket.CONFORMS_AS_WRITTEN : Bucket.REPAIRED;
        }
        if (LicenseExpressions.isSpdxLicenseExpression(value.text())) {
            return Bucket.CONFORMS_AS_WRITTEN;
        }
        return readsBack(value.text()) ? Bucket.REPAIRED : Bucket.REPAIRED_INVALID_EXPRESSION;
    }

    /**
     * The document's own value with each license replaced, where it stands, by the identifier the model
     * knows it by.
     *
     * <p>Walked once, left to right: replacing every occurrence of <code>GPL-2.0</code> would find the
     * one inside the <code>GPL-2.0-only</code> just written. A value the specification already reads is
     * returned unchanged, because the reference implementation returns its licenses in an order of its
     * own rather than the document's.</p>
     */
    public static String repaired(String value) {
        if (LicenseExpressions.isSpdxLicenseExpression(value)) {
            return value;
        }
        StringBuilder repaired = new StringBuilder();
        int cursor = 0;
        for (String license : LicenseExpressions.split(value)) {
            int at = value.indexOf(license, cursor);
            if (at < 0) {
                // not what the document wrote, i.e. a version the fallback joined back to its license
                continue;
            }
            String identifier = LicenseDictionary.shortName(license);
            repaired.append(value, cursor, at).append(identifier == null ? license : identifier);
            cursor = at + license.length();
        }
        return repaired.append(value.substring(cursor)).toString();
    }

    /**
     * Whether the reference implementation reads {@link #repaired} back as an expression, i.e. whether
     * the document's own composition survives its names being repaired.
     *
     * <p>Not a proof that the composition is the one the document meant: the licenses are located by
     * searching for them, because {@code LicenseExpressions.split} does not say where it found them.</p>
     */
    public static boolean readsBack(String value) {
        return LicenseExpressions.split(value).isEmpty()
                || SpdxExpressions.licenses(repaired(value)).isPresent();
    }

    /**
     * The licenses a value names that the list does not hold.
     *
     * <p>Asked of the licenses rather than of the value: they are joined into an expression of ours,
     * with AND and in no particular order, because what is being asked is only whether the
     * specification knows each of them. Whether the document's own composition holds is
     * {@link #readsBack}.</p>
     */
    public static List<String> unlisted(LicenseValue value) {
        List<String> licenses = read(value);
        if (licenses.isEmpty()) {
            return List.of();
        }
        Optional<List<String>> read = SpdxExpressions.licenses(String.join(" AND ", licenses));
        if (read.isPresent() && Set.copyOf(read.get()).equals(Set.copyOf(licenses))) {
            return List.of();
        }
        List<String> unlisted = new ArrayList<>();
        for (String license : licenses) {
            if (SpdxExpressions.licenses(license).isEmpty()) {
                unlisted.add(license);
            }
        }
        return unlisted;
    }
}
