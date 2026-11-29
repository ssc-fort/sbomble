/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.spi;

/**
 * The version of a service, as <a href="https://semver.org/">major.minor.patch</a>.
 *
 * <p>Versions are ordered by major, then minor, then patch, so a dependency on a service can be
 * expressed as a predicate over them.</p>
 *
 * @param major the major version
 * @param minor the minor version
 * @param patch the patch version
 *
 * @author jens dietrich
 */
public record Version(int major, int minor, int patch) implements Comparable<Version> {

    public Version {
        if (major < 0 || minor < 0 || patch < 0) {
            throw new IllegalArgumentException("a version is not negative: " + major + "." + minor + "."
                    + patch);
        }
    }

    @Override
    public int compareTo(Version other) {
        int byMajor = Integer.compare(major, other.major);
        if (byMajor != 0) {
            return byMajor;
        }
        int byMinor = Integer.compare(minor, other.minor);
        return byMinor != 0 ? byMinor : Integer.compare(patch, other.patch);
    }

    /** The version as {@code major.minor.patch}. */
    @Override
    public String toString() {
        return major + "." + minor + "." + patch;
    }
}
