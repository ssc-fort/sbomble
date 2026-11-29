package org.sscfort.functmapping.classifier.py;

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
import org.treesitter.TreeSitterPython;

/** Python standard-library callsite classification; package code is never executed. */
public final class PyClassifier {
    private static final Set<String> PY_MODULES = Set.of(("builtins sys os io pathlib tempfile shutil glob fnmatch json csv xml html "
            + "configparser tomllib pickle marshal shelve dbm sqlite3 logging warnings traceback inspect importlib pkgutil "
            + "socket ssl http urllib ftplib smtplib imaplib poplib asyncio concurrent threading multiprocessing queue sched "
            + "time datetime calendar zoneinfo locale gettext re shlex string textwrap unicodedata codecs base64 binascii struct "
            + "zlib gzip bz2 lzma zipfile tarfile hashlib hmac secrets random subprocess signal platform resource ctypes mmap "
            + "array collections itertools functools heapq bisect math cmath decimal fractions statistics unittest doctest "
            + "typing ast py_compile compileall venv ensurepip sysconfig syslog atexit types contextlib dataclasses select selectors wave tkinter argparse").split(" "));
    private static final Set<String> PY_BUILTINS = Set.of(("open eval exec compile getattr setattr delattr hasattr vars dir globals locals "
            + "__import__ print input sorted reversed iter next map filter zip enumerate list dict set frozenset tuple str bytes bytearray "
            + "memoryview int float complex sum min max round pow abs divmod format").split(" "));
    private static final Set<String> PY_CLASSES = Set.of(("pathlib.Path pathlib.PosixPath pathlib.WindowsPath pathlib.PurePath "
            + "io.StringIO io.BytesIO socket.socket ssl.SSLContext http.client.HTTPConnection http.client.HTTPSConnection "
            + "sqlite3.Connection logging.Logger logging.StreamHandler logging.FileHandler configparser.ConfigParser "
            + "zipfile.ZipFile tarfile.TarFile gzip.GzipFile bz2.BZ2File lzma.LZMAFile mmap.mmap "
            + "threading.Thread threading.Lock threading.RLock threading.Condition threading.Event threading.Semaphore threading.Timer "
            + "multiprocessing.Process multiprocessing.Pool concurrent.futures.ThreadPoolExecutor concurrent.futures.ProcessPoolExecutor "
            + "collections.deque collections.Counter collections.defaultdict collections.OrderedDict decimal.Decimal fractions.Fraction "
            + "datetime.datetime datetime.date datetime.time datetime.timedelta re.Pattern unittest.TestCase unittest.TestSuite "
            + "json.JSONDecoder json.JSONEncoder json.decoder.JSONDecoder json.encoder.JSONEncoder argparse.ArgumentParser").split(" "));
    private static final Map<String, String> FACTORIES = Map.ofEntries(
            Map.entry("builtins.open", "io.file"),
            Map.entry("io.open", "io.file"),
            Map.entry("pathlib.Path.open", "io.file"),
            Map.entry("socket.create_connection", "socket.socket"),
            Map.entry("sqlite3.connect", "sqlite3.Connection"),
            Map.entry("logging.getLogger", "logging.Logger"),
            Map.entry("tarfile.open", "tarfile.TarFile"));

    private static final SourceLanguage LANGUAGE = new SourceLanguage(PackageSources.Language.PYTHON,
            TreeSitterPython::new,
            new CallsitePatterns("/org/sscfort/functmapping/classifier/py/python-callsite-patterns.tsv"),
            PY_MODULES, PY_BUILTINS, Set.of(), PY_CLASSES, FACTORIES);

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
