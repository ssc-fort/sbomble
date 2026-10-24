package io.sbomble.corpus.licenses;

/**
 * How a document states a licensing of a component.
 *
 * @param field the field it was written in
 * @param text  the value as written
 */
public record LicenseValue(Field field, String text) {
}
