package org.sscfort.functmapping.classifier.npm;

import org.sscfort.functmapping.classifier.FunctionalityMapping;
import org.sscfort.functmapping.classifier.internal.CallsitePatterns;
import org.sscfort.functmapping.classifier.internal.PackageSources;
import org.sscfort.functmapping.classifier.internal.source.SourceCallsiteAnalyser;
import org.sscfort.functmapping.classifier.internal.source.SourceLanguage;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.treesitter.TreeSitterJavascript;

/** Node.js and browser standard-API callsite classification; package code is never executed. */
public final class NpmClassifier {
    private static final Set<String> JS_MODULES = Set.of(("assert assert/strict async_hooks buffer child_process cluster console constants crypto "
            + "dgram diagnostics_channel dns dns/promises events fs fs/promises http http2 https inspector inspector/promises module net os "
            + "path path/posix path/win32 perf_hooks process punycode querystring readline readline/promises repl stream stream/promises "
            + "stream/consumers stream/web string_decoder sys test test/reporters timers timers/promises tls trace_events tty url util "
            + "util/types v8 vm wasi worker_threads zlib sqlite").split(" "));
    private static final Set<String> JS_GLOBALS = Set.of(("JSON Reflect Object Array String Number Math RegExp Date Intl Map Set WeakMap WeakSet "
            + "Promise Buffer URL URLSearchParams TextEncoder TextDecoder WebAssembly Atomics SharedArrayBuffer Uint8Array DataView ArrayBuffer "
            + "console fetch eval Function setTimeout setInterval setImmediate clearTimeout clearInterval clearImmediate queueMicrotask "
            + "process require WebSocket Worker MessageChannel MessagePort crypto document localStorage sessionStorage indexedDB Image Audio addEventListener removeEventListener").split(" "));
    private static final Set<String> JS_CLASSES = Set.of("net.Socket", "http.Server", "https.Server", "tls.Server", "worker_threads.Worker", "worker_threads.MessageChannel", "events.EventEmitter", "console.Console", "vm.Script");
    private static final Map<String, String> FACTORIES = Map.ofEntries(
            Map.entry("http.createServer", "http.Server"),
            Map.entry("https.createServer", "https.Server"),
            Map.entry("net.createServer", "net.Server"),
            Map.entry("tls.createServer", "tls.Server"),
            Map.entry("net.connect", "net.Socket"),
            Map.entry("net.createConnection", "net.Socket"),
            Map.entry("tls.connect", "tls.TLSSocket"),
            Map.entry("Buffer.from", "Buffer"),
            Map.entry("Buffer.alloc", "Buffer"),
            Map.entry("global.Buffer.from", "Buffer"),
            Map.entry("global.Buffer.alloc", "Buffer"),
            Map.entry("fs/promises.open", "fs.FileHandle"),
            Map.entry("fs.promises.open", "fs.FileHandle"),
            Map.entry("module.createRequire", "global.require"));

    private static final SourceLanguage LANGUAGE = new SourceLanguage(PackageSources.Language.JAVASCRIPT,
            TreeSitterJavascript::new,
            new CallsitePatterns("/org/sscfort/functmapping/classifier/npm/javascript-callsite-patterns.tsv"),
            JS_MODULES, Set.of(), JS_GLOBALS, JS_CLASSES, FACTORIES);

    /** Analyses this language's source members in a supported package or directory. */
    public Set<FunctionalityMapping> analyse(File packageFile) {
        Objects.requireNonNull(packageFile, "packageFile");
        try {
            if (!java.nio.file.Files.exists(packageFile.toPath())) throw new IOException("Input does not exist: " + packageFile);
            return analyseSources(PackageSources.read(packageFile.toPath()));
        } catch (IOException exception) {
            throw new UncheckedIOException("Cannot analyse " + packageFile + ": " + exception.getMessage(), exception);
        }
    }

    /** Internal routing entry point: reuse source members already read by the facade. */
    public Set<FunctionalityMapping> analyseSources(PackageSources.Contents contents) throws IOException {
        return SourceCallsiteAnalyser.analyse(contents, LANGUAGE);
    }
}
