package org.sscfort.functmapping.classifier.internal.source;

import org.sscfort.functmapping.classifier.internal.CallsitePatterns;
import org.sscfort.functmapping.classifier.internal.PackageSources;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import org.treesitter.TSLanguage;

/** Immutable language configuration owned by a source classifier. */
public record SourceLanguage(PackageSources.Language language, Supplier<TSLanguage> grammar,
                             CallsitePatterns patterns, Set<String> modules, Set<String> builtins,
                             Set<String> globals, Set<String> classes, Map<String, String> factories) {}
