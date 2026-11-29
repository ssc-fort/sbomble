package org.sscfort.functmapping.classifier.internal;

import org.sscfort.functmapping.classifier.FunctionalityCategory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Flat full-match rules over resolved API owner, method name, and descriptor/source call kind. */
public final class CallsitePatterns {
    public record Match(FunctionalityCategory category, String detail) {}
    private record Rule(FunctionalityCategory category, Pattern owner, Pattern method,
                        Pattern descriptor, String detail) {
        boolean matches(String ownerName, String methodName, String methodDescriptor) {
            return owner.matcher(ownerName).matches() && method.matcher(methodName).matches()
                    && descriptor.matcher(methodDescriptor).matches();
        }
    }

    private final List<Rule> rules;

    public CallsitePatterns(String resource) {
        var stream = CallsitePatterns.class.getResourceAsStream(resource);
        if (stream == null) {
            throw new IllegalStateException("Missing callsite pattern resource: " + resource);
        }
        List<Rule> parsed = new ArrayList<>();
        try (var reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            int number = 0;
            while ((line = reader.readLine()) != null) {
                number++;
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] fields = line.split("\t", -1);
                if (fields.length != 5) {
                    throw new IllegalStateException("Expected five pattern fields at line " + number);
                }
                parsed.add(new Rule(FunctionalityCategory.fromLabel(fields[0]), Pattern.compile(fields[1]),
                        Pattern.compile(fields[2]), Pattern.compile(fields[3]), fields[4]));
            }
        } catch (IOException | IllegalArgumentException exception) {
            throw new IllegalStateException("Invalid callsite pattern table: " + resource, exception);
        }
        rules = List.copyOf(parsed);
    }

    public List<Match> match(String owner, String method, String descriptor) {
        return rules.stream().filter(rule -> rule.matches(owner, method, descriptor))
                .map(rule -> new Match(rule.category, rule.detail)).toList();
    }
}
