/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import io.sbomble.model.Component;
import io.sbomble.model.DomainModel;
import io.sbomble.model.Ids;
import io.sbomble.model.License;
import io.sbomble.model.Vulnerability;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link LinkResolver}: the url a component, a vulnerability or a license is described on, taken
 * from the document where it has one and constructed from the id otherwise.
 *
 * @author jens dietrich
 */
public class LinkResolverTest {

    private final LinkResolver resolver = new LinkResolver();

    // ---------------------------------------------------------------- licenses

    @Test
    public void testLicenseIsLinkedToWhereItIsDefined() {
        assertEquals("https://www.apache.org/licenses/LICENSE-2.0", resolver.forLicenseId("Apache-2.0"));
        assertEquals("https://opensource.org/license/mit", resolver.forLicenseId("MIT"));
        assertEquals("https://www.mozilla.org/en-US/MPL/2.0/", resolver.forLicenseId("MPL-2.0"));
    }

    /** The spellings the dictionary maps to a short name are linked to the page of that license. */
    @Test
    public void testTheSpellingsOfALicenseAreLinkedToTheSamePage() {
        String apache = resolver.forLicenseId("Apache-2.0");
        assertEquals(apache, resolver.forLicenseId("Apache 2.0"));
        assertEquals(apache, resolver.forLicenseId("Apache License, Version 2.0"));
        assertEquals(apache, resolver.forLicenseId("apache-2.0"));
    }

    /** A license that cannot be identified is not linked: a wrong link is worse than none. */
    @Test
    public void testUnknownLicensesAreNotLinked() {
        assertNull(resolver.forLicenseId("LicenseRef-sbomble-custom"));
        assertNull(resolver.forLicenseId("NOASSERTION"));
        assertNull(resolver.forLicenseId("Weird Corp Community License"));
        assertNull(resolver.forLicenseId(Ids.pseudoId("license", "https://example.org/license")));
        assertNull(resolver.forLicenseId(""));
        assertNull(resolver.forLicenseId(null));
    }

    /** What the document says about a license wins over the table. */
    @Test
    public void testTheUrlOfTheDocumentWinsForALicense() {
        License license = new License("Apache-2.0");
        license.setProperty("url", "https://example.org/legal/apache-2.0.txt");
        assertEquals("https://example.org/legal/apache-2.0.txt", resolver.forLicense(license));

        License withoutUrl = new License("Apache-2.0");
        assertEquals("https://www.apache.org/licenses/LICENSE-2.0", resolver.forLicense(withoutUrl));

        License placeholder = new License("MIT");
        placeholder.setProperty("url", "NOASSERTION");
        assertEquals("https://opensource.org/license/mit", resolver.forLicense(placeholder));
    }

    /** Guards the resource file: every entry is a url, and the well known licenses are in it. */
    @Test
    public void testTheLicenseTableIsWellFormed() {
        Map<String,String> urls = LinkResolver.getLicenseUrls();
        assertTrue(urls.size() > 20, "the license table has " + urls.size() + " entries");
        for (Map.Entry<String,String> entry : urls.entrySet()) {
            assertTrue(entry.getValue().startsWith("https://"),
                    entry.getKey() + " is not linked to a https url: " + entry.getValue());
            assertEquals(entry.getKey().toLowerCase(java.util.Locale.ROOT), entry.getKey(),
                    "the table is looked up in lower case");
        }
        for (String shortName : new String[] {"MIT", "Apache-2.0", "BSD-3-Clause", "EPL-2.0", "GPL-3.0-only",
                                              "LGPL-2.1-only", "MPL-2.0", "ISC"}) {
            assertNotNull(resolver.forLicenseId(shortName), shortName + " is not linked");
        }
    }

    // ---------------------------------------------------------------- vulnerabilities

    @Test
    public void testCveIsLinkedToTheRecordOfTheNationalVulnerabilityDatabase() {
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                resolver.forVulnerabilityId("CVE-2021-44228"));
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                resolver.forVulnerabilityId("cve-2021-44228"));
    }

    @Test
    public void testGhsaIdIsLinkedToTheGithubAdvisory() {
        assertEquals("https://github.com/advisories/GHSA-p6mc-m468-83gg",
                resolver.forVulnerabilityId("GHSA-p6mc-m468-83gg"));
    }

    @Test
    public void testOtherVulnerabilityIdsAreNotLinked() {
        assertNull(resolver.forVulnerabilityId("PYSEC-2021-137"));
        assertNull(resolver.forVulnerabilityId("SNYK-JAVA-ORGAPACHE-1234"));
        assertNull(resolver.forVulnerabilityId(Ids.pseudoId("vulnerability", "42")));
        assertNull(resolver.forVulnerabilityId(null));
    }

    /** The database the document names as the source knows the vulnerability best. */
    @Test
    public void testTheSourceOfTheDocumentWinsForAVulnerability() {
        Vulnerability vulnerability = new Vulnerability("CVE-2021-44228");
        vulnerability.setProperty("source", source("OSV", "https://osv.dev/vulnerability/CVE-2021-44228"));
        assertEquals("https://osv.dev/vulnerability/CVE-2021-44228",
                resolver.forVulnerability(vulnerability));
    }

    /**
     * A source that is not about this vulnerability is not a record of it. Documents in the wild name a
     * query over a whole ecosystem as the source, which would otherwise send every vulnerability of the
     * document to the same page.
     */
    @Test
    public void testASourceThatDoesNotMentionTheVulnerabilityIsIgnored() {
        Vulnerability vulnerability = new Vulnerability("CVE-2024-25710");
        vulnerability.setProperty("source",
                source("ghsa", "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven"));
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2024-25710",
                resolver.forVulnerability(vulnerability));
    }

    /** The advisories of the document are used for a vulnerability whose id addresses no known database. */
    @Test
    public void testTheAdvisoriesOfTheDocumentAreUsedAsTheLastSource() {
        Vulnerability vulnerability = new Vulnerability("PYSEC-2021-137");
        vulnerability.setProperty("source", source("pysec", "https://osv.dev/list?ecosystem=PyPI"));
        List<Object> advisories = new ArrayList<>();
        advisories.add(advisory("https://example.org/news/security"));
        advisories.add(advisory("https://osv.dev/vulnerability/PYSEC-2021-137"));
        vulnerability.setProperty("advisories", advisories);
        assertEquals("https://osv.dev/vulnerability/PYSEC-2021-137",
                resolver.forVulnerability(vulnerability));
    }

    /** SPDX has no vulnerabilities, the source of a recovered one is the locator of the advisory itself. */
    @Test
    public void testTheSourceOfARecoveredVulnerabilityCanBeTheAdvisoryItself() {
        Vulnerability vulnerability = new Vulnerability("VDB-217584");
        vulnerability.setProperty("source", "https://vuldb.com/?id.VDB-217584");
        assertEquals("https://vuldb.com/?id.VDB-217584", resolver.forVulnerability(vulnerability));
    }

    // ---------------------------------------------------------------- components

    @Test
    public void testMavenComponentIsLinkedToItsArtifactOnMavenCentral() {
        assertEquals("https://central.sonatype.com/artifact/com.google.code.gson/gson/2.10.1",
                resolver.forComponentId("pkg:maven/com.google.code.gson/gson@2.10.1"));
        // the qualifiers of a purl do not address a different artifact
        assertEquals("https://central.sonatype.com/artifact/com.google.code.gson/gson/2.10.1",
                resolver.forComponentId("pkg:maven/com.google.code.gson/gson@2.10.1?type=jar"));
        // an artifact is addressed by its group and its name, so a purl without a group is not enough
        assertNull(resolver.forComponentId("pkg:maven/gson@2.10.1"));
    }

    @Test
    public void testNpmComponentIsLinkedToItsPackageInTheNpmRegistry() {
        assertEquals("https://www.npmjs.com/package/lodash/v/4.17.21",
                resolver.forComponentId("pkg:npm/lodash@4.17.21"));
        // a scoped package: the scope is the namespace of the purl, npm writes it with a leading "@"
        assertEquals("https://www.npmjs.com/package/@babel/core/v/7.24.0",
                resolver.forComponentId("pkg:npm/%40babel/core@7.24.0"));
        assertEquals("https://www.npmjs.com/package/lodash", resolver.forComponentId("pkg:npm/lodash"));
    }

    @Test
    public void testPypiComponentIsLinkedToItsProjectOnThePythonPackageIndex() {
        assertEquals("https://pypi.org/project/flask/2.3.3/",
                resolver.forComponentId("pkg:pypi/flask@2.3.3"));
        assertEquals("https://pypi.org/project/flask/", resolver.forComponentId("pkg:pypi/flask"));
    }

    /** Only the repositories sbomble knows how to address are linked, everything else has no page. */
    @Test
    public void testComponentsOfOtherRepositoriesAreNotLinked() {
        assertNull(resolver.forComponentId("pkg:golang/github.com/gorilla/mux@1.8.0"));
        assertNull(resolver.forComponentId("pkg:cargo/serde@1.0.0"));
        assertNull(resolver.forComponentId("pkg:deb/debian/curl@7.68.0"));
        assertNull(resolver.forComponentId("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"));
        assertNull(resolver.forComponentId(Ids.pseudoId("component", "some-jar@1.0")));
        assertNull(resolver.forComponentId("this is not an id"));
        assertNull(resolver.forComponentId(null));
    }

    /** What the document says about where a component lives wins over the repository it is published in. */
    @Test
    public void testTheExternalReferencesOfTheDocumentWinForAComponent() {
        Component component = new Component("pkg:maven/com.google.code.gson/gson@2.10.1");
        List<Object> references = new ArrayList<>();
        references.add(reference("vcs", "https://github.com/google/gson.git"));
        references.add(reference("website", "https://github.com/google/gson"));
        component.setProperty("externalReferences", references);
        assertEquals("https://github.com/google/gson", resolver.forComponent(component));

        // the site of the project first, then where the sources are, then where it is published
        Component withoutWebsite = new Component("pkg:maven/com.google.code.gson/gson@2.10.1");
        List<Object> vcsOnly = new ArrayList<>();
        vcsOnly.add(reference("issue-tracker", "https://github.com/google/gson/issues"));
        vcsOnly.add(reference("vcs", "https://github.com/google/gson.git"));
        withoutWebsite.setProperty("externalReferences", vcsOnly);
        assertEquals("https://github.com/google/gson.git", resolver.forComponent(withoutWebsite));

        // and the repository if the document has nothing usable
        Component nothing = new Component("pkg:maven/com.google.code.gson/gson@2.10.1");
        List<Object> unusable = new ArrayList<>();
        unusable.add(reference("website", "NOASSERTION"));
        nothing.setProperty("externalReferences", unusable);
        assertEquals("https://central.sonatype.com/artifact/com.google.code.gson/gson/2.10.1",
                resolver.forComponent(nothing));
    }

    /** A component identified by a CPE can still carry the purl of the package as a property. */
    @Test
    public void testThePurlOfAComponentIsUsedWhenItsIdIsNotOne() {
        Component component = new Component("cpe:2.3:a:pallets:flask:2.3.3:*:*:*:*:*:*:*");
        component.setProperty("purl", "pkg:pypi/flask@2.3.3");
        assertEquals("https://pypi.org/project/flask/2.3.3/", resolver.forComponent(component));
    }

    // ---------------------------------------------------------------- the SBOMs of the test corpus

    /** gson says where it lives, and the document is believed. */
    @Test
    public void testComponentsOfADocumentThatNamesTheirSite() throws Exception {
        DomainModel model = TestResources.model(TestResources.DALEQ_CYCLONEDX_JSON);
        Component gson = model.getComponent("pkg:maven/com.google.code.gson/gson@2.13.2?type=jar");
        assertNotNull(gson);
        assertEquals("https://github.com/google/gson", resolver.forComponent(gson));
    }

    /** An SPDX package says where it is published, which is where it can be read about. */
    @Test
    public void testComponentsOfAnSpdxDocument() throws Exception {
        DomainModel model = TestResources.model(TestResources.FLASK_SPDX_JSON);
        Component flask = model.getComponent("pkg:pypi/flask@2.3.3");
        assertNotNull(flask);
        assertEquals("https://pypi.org/project/flask/2.3.3/#files", resolver.forComponent(flask));
    }

    /**
     * Every vulnerability of the document that enriched yamf is a CVE, and the source it names is a query
     * over the maven ecosystem rather than a record. Each of them is linked to its own record.
     */
    @Test
    public void testEveryVulnerabilityOfYamfIsLinkedToItsOwnRecord() throws Exception {
        DomainModel model = TestResources.model(TestResources.YAMF_CYCLONEDX_JSON);
        assertTrue(model.getVulnerabilities().size() >= 10, "yamf has "
                + model.getVulnerabilities().size() + " vulnerabilities");
        for (Vulnerability vulnerability : model.getVulnerabilities().values()) {
            String url = resolver.forVulnerability(vulnerability);
            assertEquals("https://nvd.nist.gov/vuln/detail/" + vulnerability.getId(), url,
                    vulnerability.getId() + " is linked to " + url);
        }
    }

    /** Nothing in the corpus makes the resolver fail, and everything it returns is a url. */
    @Test
    public void testTheCorpusIsResolvedWithoutSurprises() throws Exception {
        int components = 0;
        int vulnerabilities = 0;
        int licenses = 0;
        for (String name : TestResources.ALL) {
            DomainModel model = TestResources.model(name);
            for (Component component : model.getComponents().values()) {
                components += count(resolver.forComponent(component), name, component.getId());
            }
            for (Vulnerability vulnerability : model.getVulnerabilities().values()) {
                vulnerabilities += count(resolver.forVulnerability(vulnerability), name,
                        vulnerability.getId());
            }
            for (License license : model.getLicenses().values()) {
                licenses += count(resolver.forLicense(license), name, license.getId());
            }
        }
        assertTrue(components > 0, "no component of the corpus is linked");
        assertTrue(vulnerabilities > 0, "no vulnerability of the corpus is linked");
        assertTrue(licenses > 0, "no license of the corpus is linked");
    }

    private int count(String url, String sbom, String id) {
        if (url == null) {
            return 0;
        }
        assertTrue(url.startsWith("https://") || url.startsWith("http://"),
                id + " of " + sbom + " is linked to " + url + ", which is not a url");
        return 1;
    }

    // ---------------------------------------------------------------- helpers

    private Map<String,Object> source(String name, String url) {
        Map<String,Object> source = new LinkedHashMap<>();
        source.put("name", name);
        source.put("url", url);
        return source;
    }

    private Map<String,Object> advisory(String url) {
        Map<String,Object> advisory = new LinkedHashMap<>();
        advisory.put("url", url);
        return advisory;
    }

    private Map<String,Object> reference(String type, String url) {
        Map<String,Object> reference = new LinkedHashMap<>();
        reference.put("url", url);
        reference.put("type", type);
        return reference;
    }
}
