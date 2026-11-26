package org.sscfort.functmapping.classifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class FunctionalityCategoryTest {
    @Test void enumMatchesTheCurrentTaxonomyExactly() throws Exception {
        String taxonomy;
        try (var stream = getClass().getResourceAsStream("/package-functionality-taxonomy.md")) {
            assertNotNull(stream, "Missing taxonomy fixture: /package-functionality-taxonomy.md");
            taxonomy = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
        var matcher = java.util.regex.Pattern.compile("(?m)^\\| `([^`]+)` \\|").matcher(taxonomy);
        Set<String> expected = new java.util.HashSet<>();
        while (matcher.find()) expected.add(matcher.group(1));
        assertEquals(expected, Arrays.stream(FunctionalityCategory.values()).map(FunctionalityCategory::label).collect(Collectors.toSet()));
    }

}
