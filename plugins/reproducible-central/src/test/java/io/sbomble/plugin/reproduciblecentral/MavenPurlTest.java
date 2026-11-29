/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.plugin.reproduciblecentral;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests {@link MavenPurl}: reading the Maven coordinates of a package url.
 *
 * @author jens dietrich
 */
public class MavenPurlTest {

    @Test
    public void testAPlainMavenPurl() throws Exception {
        MavenPurl purl = MavenPurl.parse("pkg:maven/com.google.code.gson/gson@2.13.0");
        assertEquals("com.google.code.gson", purl.groupId());
        assertEquals("gson", purl.artifactId());
        assertEquals("2.13.0", purl.version());
        assertEquals("com.google.code.gson:gson:2.13.0", purl.key());
    }

    @Test
    public void testQualifiersAndSubpathAreIgnored() throws Exception {
        MavenPurl purl = MavenPurl.parse("pkg:maven/org.example/lib@1.0?type=jar&classifier=sources#some/path");
        assertEquals(new MavenPurl("org.example", "lib", "1.0"), purl);
    }

    @Test
    public void testSchemeAndTypeAreCaseInsensitive() throws Exception {
        assertEquals(new MavenPurl("org.example", "lib", "1.0"), MavenPurl.parse("PKG:Maven/org.example/lib@1.0"));
    }

    @Test
    public void testComponentsArePercentDecodedButAPlusIsKept() throws Exception {
        assertEquals("1.0+build.7", MavenPurl.parse("pkg:maven/org.example/lib@1.0%2Bbuild.7").version());
        assertEquals("1.0+build.7", MavenPurl.parse("pkg:maven/org.example/lib@1.0+build.7").version());
        assertEquals("a lib", MavenPurl.parse("pkg:maven/org.example/a%20lib@1.0").artifactId());
    }

    @Test
    public void testAMalformedEscapeIsKeptLiterally() throws Exception {
        assertEquals("1.0%zz", MavenPurl.parse("pkg:maven/org.example/lib@1.0%zz").version());
        assertEquals("1.0%", MavenPurl.parse("pkg:maven/org.example/lib@1.0%").version());
    }

    @Test
    public void testAnotherTypeIsNotMaven() {
        MavenPurl.NotAMavenPurlException e = assertThrows(MavenPurl.NotAMavenPurlException.class,
                () -> MavenPurl.parse("pkg:npm/%40angular/core@17.0.0"));
        assertTrue(e.getMessage().contains("'npm'"));
    }

    @Test
    public void testAVersionIsRequired() {
        MavenPurl.NotAMavenPurlException e = assertThrows(MavenPurl.NotAMavenPurlException.class,
                () -> MavenPurl.parse("pkg:maven/org.example/lib"));
        assertTrue(e.getMessage().contains("no version"));
        assertThrows(MavenPurl.NotAMavenPurlException.class, () -> MavenPurl.parse("pkg:maven/org.example/lib@"));
    }

    @Test
    public void testAGroupIdIsRequired() {
        MavenPurl.NotAMavenPurlException e = assertThrows(MavenPurl.NotAMavenPurlException.class,
                () -> MavenPurl.parse("pkg:maven/lib@1.0"));
        assertTrue(e.getMessage().contains("group id"));
    }

    @Test
    public void testSomethingThatIsNotAPurl() {
        MavenPurl.NotAMavenPurlException e = assertThrows(MavenPurl.NotAMavenPurlException.class,
                () -> MavenPurl.parse("com.google.code.gson:gson:2.13.0"));
        assertTrue(e.getMessage().contains("not a package url"));
    }
}
