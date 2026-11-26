package org.sscfort.functmapping.classifier.internal;

import static org.junit.jupiter.api.Assertions.*;
import static org.sscfort.functmapping.classifier.FunctionalityCategory.*;
import org.sscfort.functmapping.classifier.FunctionalityMapping;
import org.sscfort.functmapping.classifier.internal.source.SourceClassifierTestSupport;
import org.sscfort.functmapping.classifier.FunctionalityAnalyser;
import java.io.File;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PackageSourcesTest extends SourceClassifierTestSupport {
    private final FunctionalityAnalyser analyser = new FunctionalityAnalyser();

    @Override protected Set<FunctionalityMapping> analyseFile(File file) {
        return analyser.analyse(file);
    }

    @ParameterizedTest
    @ValueSource(strings = {".tgz", ".tar.gz", ".tar", ".whl", ".zip"})
    void readsPackageArchivesWithoutExecutingOrExtracting(String extension) throws Exception {
        Map<String, String> members = new LinkedHashMap<>();
        members.put("package/example.py", "import json\njson.loads('{}')\n");
        members.put("package/index.js", "JSON.parse('{}');");
        members.put("package/node_modules/other/index.js", "eval('never-executed');");
        members.put("package/.venv/lib/example.py", "exec('never-executed')\n");
        members.put("package/module.pyi", "from typing import Any\n");
        members.put("package/types.d.ts", "export declare const x: string;");
        members.put("package/pyproject.toml", "[project]\nname='example'\n");
        Path archive = archive(extension, members);
        var result = analyser.analyse(archive.toFile());
        assertEquals(Set.of(STRUCTURED_DATA), categories(result));
        assertEquals(2, result.size());
        assertTrue(result.stream().allMatch(f -> f.reason().contains("package/")));
        assertEquals(List.copyOf(result), List.copyOf(analyser.analyse(archive.toFile())));
        assertThrows(UnsupportedOperationException.class, result::clear);
    }

    @Test void directorySkipsInstalledDependenciesAndNeverRunsInput() throws Exception {
        Path marker = temporary.resolve("must-not-exist");
        Path root = directory(Map.of("entry.py", "open('" + marker + "', 'w')\n", "entry.js", "require('fs').writeFileSync('" + marker + "', 'value');",
                "node_modules/dependency/index.js", "eval('x');", ".venv/dependency.py", "exec('x')\n"));
        assertEquals(Set.of(FILESYSTEM_WRITE), categories(analyser.analyse(root.toFile())));
        assertFalse(Files.exists(marker));
    }

    @Test void malformedArchiveFailsExplicitly() throws Exception {
        Path invalid = temporary.resolve("broken.tgz");
        Files.writeString(invalid, "not gzip");
        assertThrows(UncheckedIOException.class, () -> analyser.analyse(invalid.toFile()));
    }

}
