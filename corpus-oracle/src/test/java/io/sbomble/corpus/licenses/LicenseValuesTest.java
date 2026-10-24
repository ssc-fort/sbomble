package io.sbomble.corpus.licenses;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LicenseValuesTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static List<LicenseValue> cycloneDx(String json) throws Exception {
        JsonNode bom = MAPPER.readTree(json);
        return LicenseValues.cycloneDx(bom);
    }

    @Test
    void readsAnIdentifier() throws Exception {
        assertEquals(List.of(new LicenseValue(Field.CDX_LICENSE_ID, "MIT")),
                cycloneDx("""
                        {"components": [{"licenses": [{"license": {"id": "MIT"}}]}]}"""));
    }

    @Test
    void readsANameAndTheUrlItIsNotRead() throws Exception {
        assertEquals(List.of(new LicenseValue(Field.CDX_LICENSE_NAME, "Bouncy Castle Licence")),
                cycloneDx("""
                        {"components": [{"licenses": [{"license": {
                           "name": "Bouncy Castle Licence", "url": "https://bouncycastle.org"}}]}]}"""));
    }

    @Test
    void readsAnExpression() throws Exception {
        assertEquals(List.of(new LicenseValue(Field.CDX_EXPRESSION, "MIT OR Apache-2.0")),
                cycloneDx("""
                        {"components": [{"licenses": [{"expression": "MIT OR Apache-2.0"}]}]}"""));
    }

    @Test
    void readsTheLicensesOfANestedComponent() throws Exception {
        assertEquals(
                List.of(new LicenseValue(Field.CDX_LICENSE_ID, "MIT"),
                        new LicenseValue(Field.CDX_LICENSE_ID, "ISC")),
                cycloneDx("""
                        {"components": [{"licenses": [{"license": {"id": "MIT"}}],
                          "components": [{"licenses": [{"license": {"id": "ISC"}}]}]}]}"""));
    }

    @Test
    void readsTheLicensesOfTheRootComponent() throws Exception {
        assertEquals(List.of(new LicenseValue(Field.CDX_LICENSE_ID, "Apache-2.0")),
                cycloneDx("""
                        {"metadata": {"component": {"licenses": [{"license": {"id": "Apache-2.0"}}]}}}"""));
    }

    @Test
    void readsNothingFromTheLicensingOfTheDocumentItself() throws Exception {
        assertEquals(List.of(),
                cycloneDx("""
                        {"metadata": {"licenses": [{"expression": "CC0-1.0"}]}}"""));
    }

    private static List<LicenseValue> spdx(String json) throws Exception {
        return LicenseValues.spdx(MAPPER.readTree(json));
    }

    @Test
    void readsBothLicenseFieldsOfAPackage() throws Exception {
        assertEquals(
                List.of(new LicenseValue(Field.SPDX_LICENSE_CONCLUDED, "MIT"),
                        new LicenseValue(Field.SPDX_LICENSE_DECLARED, "MIT OR Apache-2.0")),
                spdx("""
                        {"packages": [{"licenseConcluded": "MIT",
                                       "licenseDeclared": "MIT OR Apache-2.0"}]}"""));
    }

    @Test
    void readsWhatAPackageSaysItDoesNotKnow() throws Exception {
        assertEquals(List.of(new LicenseValue(Field.SPDX_LICENSE_CONCLUDED, "NOASSERTION")),
                spdx("""
                        {"packages": [{"licenseConcluded": "NOASSERTION"}]}"""));
    }

    @Test
    void readsNothingFromAFileOrTheDocumentItself() throws Exception {
        assertEquals(List.of(), spdx("""
                {"dataLicense": "CC0-1.0",
                 "files": [{"licenseConcluded": "MIT", "licenseInfoInFiles": ["MIT"]}],
                 "snippets": [{"licenseConcluded": "MIT"}]}"""));
    }

    @Test
    void readsAFieldWrittenEmpty() throws Exception {
        assertEquals(List.of(new LicenseValue(Field.CDX_LICENSE_ID, "")),
                cycloneDx("""
                        {"components": [{"licenses": [{"license": {"id": ""}}]}]}"""));
    }

    @Test
    void readsNothingWhereTheFieldHoldsNoValue() throws Exception {
        assertEquals(List.of(), cycloneDx("""
                {"components": [{"licenses": [{"license": {"id": null}}]}]}"""));
        assertEquals(List.of(), cycloneDx("""
                {"components": [{"licenses": [{"license": {"id": {"x": 1}}}]}]}"""));
    }
}
