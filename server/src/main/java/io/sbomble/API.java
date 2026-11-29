/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.sbomble.api.BadRequestException;
import io.sbomble.api.NoSbomException;
import io.sbomble.api.NotFoundException;
import io.sbomble.api.NodeProperties;
import io.sbomble.api.Nodes;
import io.sbomble.api.Requests;
import io.sbomble.api.TreeBuilder;
import io.sbomble.model.Component;
import io.sbomble.model.Index;
import io.sbomble.model.License;
import io.sbomble.model.Location;
import io.sbomble.model.Sbom;
import io.sbomble.model.SbomCopy;
import io.sbomble.model.Vulnerability;
import io.sbomble.sbom.SBOMParseException;
import io.sbomble.spi.Analysis;
import io.sbomble.spi.DataProvider;
import io.sbomble.spi.Result;
import io.sbomble.spi.ServiceUnavailableException;
import io.sbomble.spi.Services;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The REST API of the sbomble server.
 *
 * <p>The server has two states: <em>empty</em>, with no SBOM loaded, and <em>loaded</em>, with exactly one
 * SBOM. It starts empty unless an SBOM was given on the command line; <code>POST /sbom</code> moves it to
 * loaded (and replaces the document if one was already loaded), <code>DELETE /sbom</code> moves it back to
 * empty. Endpoints that need an SBOM answer with 404 and <code>"state": "empty"</code> while the server is
 * empty; the listing endpoints are well defined in both states and simply return nothing.</p>
 *
 * <p>The document itself is served by <code>GET /raw</code>, and by <code>GET /source</code> as a page
 * that can be read, with the lines a node was defined on marked; everything else the server answers is a
 * view of the model that was built from it.</p>
 *
 * <p>Ids (purls, CPEs, CVE and advisory ids, license short names) are taken from the path, they can be
 * sent as-is or percent-encoded, see {@link Requests}. Every endpoint that addresses a node by id
 * answers with 404 if there is no node with this id.</p>
 *
 * @author jens dietrich
 */
@RestController
public class API {

    /** The logger used by the API module. */
    public static final Logger LOGGER = LoggerFactory.getLogger(API.class);

    /** Reads the form an analysis request states. Shared: a mapper is thread safe once configured, and
     * this one is never reconfigured. */
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SbomService service;
    private final SbombleProperties properties;
    private final Services services;
    private final MermaidGenerator mermaidGenerator = new MermaidGenerator();
    private final SourceRenderer sourceRenderer = new SourceRenderer();
    private final LinkResolver links = new LinkResolver();
    private final NodeProperties nodeProperties;

    public API(SbomService service, SbombleProperties properties, Services services) {
        this.service = service;
        this.properties = properties;
        this.services = services;
        this.nodeProperties = new NodeProperties(services, properties.getProviderTimeout());
    }

    // ---------------------------------------------------------------- dependency tree

    /**
     * The dependency tree API: returns the SBOM represented as a tree, the top level object is the node
     * that represents the program the SBOM is for.
     */
    @GetMapping("/tree")
    public Map<String,Object> tree(HttpServletRequest request) {
        LOGGER.debug("GET /tree");
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        Sbom sbom = service.getSbom();
        TreeBuilder.Expansion expansion = "full".equalsIgnoreCase(request.getParameter("expand"))
                ? TreeBuilder.Expansion.FULL : TreeBuilder.Expansion.FIRST;
        boolean includeProperties = Requests.booleanParameter(request, "properties", false);
        TreeBuilder builder = new TreeBuilder(expansion, includeProperties, properties.getTreeMaxNodes());
        Map<String,Object> tree = builder.build(sbom);
        LOGGER.debug("GET /tree returns {} nodes for the SBOM {}", Integer.valueOf(builder.getNodeCount()),
                sbom.getId());
        return tree;
    }

    /**
     * The mermaid API: returns the SBOM rendered as a mermaid flowchart, the representation the client
     * displays. The conversion happens here rather than in the client so that it can be tested.
     *
     * <p><code>tests=false</code> leaves the test dependencies out -- the components the model flagged as
     * such and everything the figure only reached through them. The figure is rendered for what is left,
     * so the copy numbers and the size of the figure are those of the smaller graph. The default is to
     * draw them.</p>
     */
    @GetMapping(value = "/mermaid", produces = "text/plain;charset=UTF-8")
    public String mermaid(HttpServletRequest request) {
        boolean includeTests = Requests.booleanParameter(request, "tests", true);
        LOGGER.debug("GET /mermaid, tests={}", Boolean.valueOf(includeTests));
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        return mermaidGenerator.generate(service.getSbom(), includeTests);
    }

    /**
     * The metadata API: returns what the SBOM says about itself -- the format, the version of the format,
     * and the document level information of the document (the <code>metadata</code> object and the tools
     * of a CycloneDX document, the <code>creationInfo</code> of an SPDX document, ...).
     *
     * <p>The formats differ here and keep changing, so the result is a flat table rather than a fixed
     * structure: nested objects contribute dotted keys, and the elements of an array are numbered from 1,
     * e.g. <code>metadata.timestamp</code> and
     * <code>metadata.tools.components.1.bom-ref</code>.</p>
     */
    @GetMapping("/metadata")
    public Map<String,Object> metadata() {
        LOGGER.debug("GET /metadata");
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        return service.getSbom().getMetadata().flatten();
    }

    /**
     * The metadata summary API: returns a one line, plain text summary of what the SBOM says about itself
     * -- the format and its version with a link to the specification, the time the document was created,
     * and the tools that produced it.
     *
     * <p>The creation time is written the way the locale given as <code>locale</code> writes a date and a
     * time -- a language tag such as <code>en-NZ</code> or <code>de-DE</code>, so that a client can pass
     * the locale of the reader. <code>en-US</code> is used if the parameter is missing or is not a
     * language tag.</p>
     */
    @GetMapping(value = "/metadatasummary", produces = "text/plain;charset=UTF-8")
    public String metadataSummary(HttpServletRequest request) {
        String locale = request.getParameter("locale");
        LOGGER.debug("GET /metadatasummary, locale={}", locale);
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        return service.getSbom().getMetadataSummary(locale(locale));
    }

    /** The locale a request asks for, en-US if it does not ask for one that can be read. */
    private Locale locale(String tag) {
        if (tag == null || tag.trim().isEmpty()) {
            return Locale.US;
        }
        Locale locale = Locale.forLanguageTag(tag.trim());
        if (locale.getLanguage().isEmpty()) {
            LOGGER.error("{} is not a language tag, using en-US", tag);
            return Locale.US;
        }
        return locale;
    }

    // ---------------------------------------------------------------- components

    /**
     * The component details API: returns what is known about the component with the id given in the path,
     * a purl or a CPE.
     *
     * <p>The response says what the node is -- its <code>id</code> and its <code>type</code> -- and
     * nothing else of its own. Everything else is an answer: every data provider that is loaded is asked
     * about the component, and <code>properties</code> holds what each of them said, keyed by the id of
     * the provider. What the component is called, what it depends on and which licenses it is under are
     * the answer of the provider <code>sbom</code>, which reads the document and is one provider among
     * them, see <code>io.sbomble.spi.sbom</code>.</p>
     *
     * <p>A provider that does not know the component contributes nothing, a provider that fails
     * contributes an <code>error</code>, see {@link NodeProperties}. The providers that are loaded and
     * the names they are shown under are what {@link #services()} returns.</p>
     *
     * <p>What a document says about a license or a vulnerability of the component is part of that node
     * rather than of this one, and related nodes are referenced by their id: follow the id to the API for
     * that kind of node.</p>
     */
    @GetMapping("/components/**")
    public Map<String,Object> component(HttpServletRequest request) {
        String id = Requests.id(request, "/components/");
        LOGGER.debug("GET /components/{}", id);
        if (id == null) {
            throw new NotFoundException("component", "<missing id>");
        }
        Component component = service.getIndex().getComponent(id);
        if (component == null) {
            LOGGER.debug("GET /components/{} : no such component", id);
            throw new NotFoundException("component", id);
        }
        return Nodes.component(component, nodeProperties.forComponent(id));
    }

    /** Lists the components of the model, supports the parameters q, offset and limit. */
    @GetMapping("/components")
    public Map<String,Object> components(HttpServletRequest request) {
        LOGGER.debug("GET /components");
        Index index = service.getIndex();
        List<Map<String,Object>> entries = new ArrayList<>();
        String query = query(request);
        for (Component component : index.getComponents().values()) {
            if (!matches(query, component.getId(), component.getName())) {
                continue;
            }
            Map<String,Object> entry = Nodes.componentReference(component);
            entry.put("duplicateCount", Integer.valueOf(component.getDuplicateCount()));
            entry.put("licenses", Nodes.idsOfLicenses(Nodes.collectLicenses(component)));
            entry.put("vulnerabilities",
                    Nodes.idsOfVulnerabilities(Nodes.collectVulnerabilities(component)));
            entries.add(entry);
        }
        return page(request, "components", entries);
    }

    // ---------------------------------------------------------------- vulnerabilities

    /**
     * The vulnerability details API: returns what is known about the vulnerability with the id given in
     * the path, a CVE or an advisory id. What that is comes from the data providers and is keyed by the
     * id of the provider, see {@link #component(HttpServletRequest)}.
     */
    @GetMapping("/vulnerabilities/**")
    public Map<String,Object> vulnerability(HttpServletRequest request) {
        String id = Requests.id(request, "/vulnerabilities/");
        LOGGER.debug("GET /vulnerabilities/{}", id);
        if (id == null) {
            throw new NotFoundException("vulnerability", "<missing id>");
        }
        Vulnerability vulnerability = service.getIndex().getVulnerability(id);
        if (vulnerability == null) {
            LOGGER.debug("GET /vulnerabilities/{} : no such vulnerability", id);
            throw new NotFoundException("vulnerability", id);
        }
        return Nodes.vulnerability(vulnerability, nodeProperties.forVulnerability(id));
    }

    /** Lists the vulnerabilities of the model, supports the parameters q, offset and limit. */
    @GetMapping("/vulnerabilities")
    public Map<String,Object> vulnerabilities(HttpServletRequest request) {
        LOGGER.debug("GET /vulnerabilities");
        List<Map<String,Object>> entries = new ArrayList<>();
        String query = query(request);
        for (Vulnerability vulnerability : service.getIndex().getVulnerabilities().values()) {
            if (!matches(query, vulnerability.getId(), null)) {
                continue;
            }
            Map<String,Object> entry = new LinkedHashMap<>();
            entry.put("id", vulnerability.getId());
            entry.put("affectedComponents", Integer.valueOf(vulnerability.getAffectedComponents().size()));
            entries.add(entry);
        }
        return page(request, "vulnerabilities", entries);
    }

    // ---------------------------------------------------------------- licenses

    /**
     * The license details API: returns what is known about the license with the short name given in the
     * path. What that is comes from the data providers and is keyed by the id of the provider, see
     * {@link #component(HttpServletRequest)}.
     */
    @GetMapping("/licenses/**")
    public Map<String,Object> license(HttpServletRequest request) {
        String id = Requests.id(request, "/licenses/");
        LOGGER.debug("GET /licenses/{}", id);
        if (id == null) {
            throw new NotFoundException("license", "<missing id>");
        }
        License license = service.getIndex().getLicense(id);
        if (license == null) {
            LOGGER.debug("GET /licenses/{} : no such license", id);
            throw new NotFoundException("license", id);
        }
        return Nodes.license(license, nodeProperties.forLicense(id));
    }

    /** Lists the licenses of the model, supports the parameters q, offset and limit. */
    @GetMapping("/licenses")
    public Map<String,Object> licenses(HttpServletRequest request) {
        LOGGER.debug("GET /licenses");
        List<Map<String,Object>> entries = new ArrayList<>();
        String query = query(request);
        for (License license : service.getIndex().getLicenses().values()) {
            if (!matches(query, license.getId(), license.getStringProperty(Component.NAME))) {
                continue;
            }
            Map<String,Object> entry = Nodes.licenseReference(license);
            entry.put("components", Integer.valueOf(license.getComponents().size()));
            entries.add(entry);
        }
        return page(request, "licenses", entries);
    }

    /**
     * The raw document API: returns the SBOM document that is loaded, byte for byte as it arrived -- the
     * file that was given on the command line, or what was uploaded.
     *
     * <p>This is the document itself, not a view of it. Everything else the server answers is what it
     * made of the document, and a model cannot be turned back into the file it was built from: a parser
     * normalises, leaves out what it does not represent, and says nothing about how the file was laid
     * out. So this is what to read when the question is what the document actually says, and it is the
     * file the checksums of <code>/hash</code> identify.</p>
     *
     * <p>It is served as the format it is -- <code>application/json</code> or
     * <code>application/xml</code> -- with no charset of the server's own: an XML document declares its
     * encoding itself, and nothing is re-encoded on the way out. The name the document arrived under is
     * offered as the file name, so that a browser saving the response keeps it.</p>
     */
    @GetMapping("/raw")
    public ResponseEntity<byte[]> raw() {
        LOGGER.debug("GET /raw");
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        byte[] document = service.getDocument();
        if (document == null) {
            // an SBOM is loaded but the document it came from is not held: cannot happen through the
            // service, which keeps the two together, so this is a guard rather than a case
            LOGGER.error("an SBOM is loaded but the document it was imported from is not available");
            throw new NoSbomException();
        }
        String encoding = service.getDocumentEncoding();
        MediaType type = "xml".equals(encoding) ? MediaType.APPLICATION_XML : MediaType.APPLICATION_JSON;
        LOGGER.debug("GET /raw returns {} bytes of {}", Integer.valueOf(document.length), type);
        return ResponseEntity.ok()
                .contentType(type)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "inline; filename=\"" + fileName(service.getSbom().getSource()) + "\"")
                .body(document);
    }

    /**
     * The source view API: returns the SBOM document that is loaded as a page that can be read -- the
     * same bytes <code>GET /raw</code> serves, laid out line by line and numbered, with the lines given
     * as <code>lines</code> marked.
     *
     * <p><code>lines</code> is a range of lines (<code>12-30</code>), a single line (<code>12</code>), or
     * a comma separated list of either (<code>12-30,45</code>) -- the form the locations of a node are
     * written in, see {@link Location}. A part of the parameter that does not denote a range of lines is
     * ignored, so a parameter that says nothing yields the document with nothing marked rather than an
     * error. The page scrolls to the first line that is marked.</p>
     *
     * <p>The document is shown exactly as it arrived: nothing is reformatted or pretty printed, because
     * the line numbers a node records are the line numbers of that file and mean nothing about any other
     * layout of it. This is the only difference to <code>/raw</code> -- the bytes are the same, the
     * response is a page rather than the file.</p>
     */
    @GetMapping(value = "/source", produces = "text/html;charset=UTF-8")
    public ResponseEntity<String> source(HttpServletRequest request) {
        String lines = request.getParameter("lines");
        LOGGER.debug("GET /source, lines={}", lines);
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        byte[] document = service.getDocument();
        if (document == null) {
            LOGGER.error("an SBOM is loaded but the document it was imported from is not available");
            throw new NoSbomException();
        }
        Sbom sbom = service.getSbom();
        List<Location> highlighted = Location.parseAll(lines);
        String html = sourceRenderer.render(document, service.getDocumentEncoding(),
                fileName(sbom.getSource()), sourceSubtitle(sbom), highlighted);
        LOGGER.debug("GET /source returns the document with {} ranges of lines marked",
                Integer.valueOf(highlighted.size()));
        return ResponseEntity.ok().contentType(MediaType.valueOf("text/html;charset=UTF-8")).body(html);
    }

    /** What the source view says about the document in its header: the format, and the checksum. */
    private String sourceSubtitle(Sbom sbom) {
        StringBuilder subtitle = new StringBuilder();
        if (sbom.getFormat() != null) {
            subtitle.append(sbom.getFormat());
            if (sbom.getSpecVersion() != null) {
                subtitle.append(' ').append(sbom.getSpecVersion());
            }
        }
        String sha256 = sbom.getStringProperty(Sbom.SHA256);
        if (sha256 != null) {
            if (subtitle.length() > 0) {
                subtitle.append(" · ");
            }
            subtitle.append("sha256 ").append(sha256);
        }
        return subtitle.toString();
    }

    /**
     * The name a document is offered under, from the name it arrived under. Everything that would end the
     * quoted string of the header, or is not printable ascii, is replaced, so that the name a document
     * was uploaded with cannot break the header it is written into.
     */
    private String fileName(String source) {
        if (source == null || source.trim().isEmpty()) {
            return "sbom";
        }
        StringBuilder name = new StringBuilder();
        for (char c : source.trim().toCharArray()) {
            name.append(c >= 0x20 && c < 0x7f && c != '"' && c != '\\' ? c : '_');
        }
        return name.toString();
    }

    /**
     * The hash API: the checksums of the document that is loaded, as algorithm to value, e.g.
     * <code>{"sha256": "8f4c..."}</code>.
     *
     * <p>The checksum is computed over the bytes of the document as they arrived -- the file that was
     * given on the command line, or what was uploaded -- so it identifies the file itself. It is what to
     * quote when reporting what an analysis was run against.</p>
     */
    @GetMapping("/hash")
    public Map<String,String> hash() {
        LOGGER.debug("GET /hash");
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        return service.getSbom().getHashes();
    }

    // ---------------------------------------------------------------- services

    /**
     * The services API: returns the data providers that are loaded, keyed by the id they contribute their
     * properties under, e.g.
     * <code>{"sbom": {"name": "SBOM", "about": "...", "kinds": ["component","license","vulnerability"]}}</code>.
     *
     * <p>A provider that answers about more than one kind of node is listed once, with every kind it
     * answers about, also when it is several implementation classes reporting the same id.</p>
     *
     * <p>This is what a client needs to make sense of the <code>properties</code> of a node: those are
     * keyed by the id of a provider, and <code>name</code> is what to show that block under.</p>
     *
     * <p>Only the providers that are part of the server are listed. A provider that said it was
     * unavailable when the server started was not loaded and is not one of them, see
     * {@link Services}. The endpoint is well defined while the server is empty -- which providers are
     * loaded does not depend on a document.</p>
     */
    @GetMapping("/services")
    public Map<String,Object> services() {
        LOGGER.debug("GET /services");
        // the providers are grouped by the id they report: a provider a client sees under one id can be
        // several implementation classes, one per kind of node, see Nodes.service
        Map<String,List<DataProvider>> byId = new LinkedHashMap<>();
        for (DataProvider provider : services.dataProviders()) {
            byId.computeIfAbsent(provider.id(), key -> new ArrayList<>()).add(provider);
        }
        Map<String,Object> result = new LinkedHashMap<>();
        for (Map.Entry<String,List<DataProvider>> group : byId.entrySet()) {
            result.put(group.getKey(), service(group.getValue()));
        }
        return result;
    }

    /**
     * How the services API describes one data provider: the name it is shown under, what it says about
     * itself, and the kinds of node it answers about.
     *
     * <p>A provider is what a client sees under one id, which can be more than one implementation class:
     * the providers of <code>io.sbomble.spi.sbom</code> are three classes, one per kind of node, that all
     * report the id <code>sbom</code> and are one provider to a client. They are described here as one,
     * with <code>kinds</code> holding every kind the group answers about. The name and the description
     * are those of the first of them -- classes that share an id are one provider and are expected to
     * agree on both, and it is logged if they do not.</p>
     *
     * @param group the providers that report the same id, in the order they were loaded, never empty
     */
    private Map<String,Object> service(List<DataProvider> group) {
        DataProvider first = group.get(0);
        List<String> kinds = new ArrayList<>();
        for (DataProvider provider : group) {
            if (!first.name().equals(provider.name()) || !first.about().equals(provider.about())) {
                LOGGER.error("the data providers {} and {} share the id {} but describe themselves "
                        + "differently, the description of {} is used",
                        first.getClass().getName(), provider.getClass().getName(), first.id(),
                        first.getClass().getName());
            }
            for (String kind : services.kinds(provider)) {
                if (!kinds.contains(kind)) {
                    kinds.add(kind);
                }
            }
        }
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("name", first.name());
        result.put("about", first.about());
        result.put("kinds", kinds);
        return result;
    }

    // ---------------------------------------------------------------- analyses

    /**
     * The analyses API: returns the analyses that are in use, each with the id it is addressed by and the
     * version it reports. An analysis whose dependencies are not satisfied is not one of them, see
     * {@link Services}.
     */
    @GetMapping("/analyses")
    public List<Map<String,Object>> analyses() {
        LOGGER.debug("GET /analyses");
        List<Map<String,Object>> result = new ArrayList<>();
        for (Analysis analysis : services.analysisProviders()) {
            Map<String,Object> described = new LinkedHashMap<>();
            described.put("id", analysis.id());
            described.put("version", analysis.getVersion().toString());
            described.put("name", analysis.name());
            described.put("about", analysis.about());
            result.add(described);
        }
        return result;
    }

    /**
     * The analysis form API: returns the options an analysis takes as a
     * <a href="https://json-schema.org/">json schema</a>, which is what a client builds its form from.
     * The keys and types the schema declares are the keys and types of the <code>form</code> parameter of
     * {@link #analysisReport(String, String)}.
     */
    @GetMapping(value = "/analysis/{id}/form", produces = MediaType.APPLICATION_JSON_VALUE)
    public String analysisForm(@PathVariable("id") String id) {
        LOGGER.debug("GET /analysis/{}/form", id);
        return analysisById(id).getFormSchema();
    }

    /**
     * The analysis API: runs an analysis over the SBOM that is loaded and returns its report as markdown.
     *
     * <p>The filled in form is the <code>form</code> parameter, a json object keyed as the schema of the
     * analysis declares -- a parameter rather than a path segment because a value can be a list or an
     * object, which does not survive a path. The analysis is still only read: the same form over the same
     * document is the same report.</p>
     *
     * @param id the id of the analysis
     * @param form the filled in form as json, absent or empty to run the analysis with no options
     */
    @GetMapping(value = "/analysis/{id}/md", produces = "text/markdown;charset=UTF-8")
    public String analysisReport(@PathVariable("id") String id,
                                 @RequestParam(value = "form", required = false) String form)
            throws ServiceUnavailableException {
        LOGGER.debug("GET /analysis/{}/md", id);
        return analysisById(id).getAnalysisReport(document(), form(form));
    }

    /**
     * The analysis API in json: the same run as {@link #analysisReport(String, String)}, returning the
     * findings rather than the report rendered from them, so that a client can count, group and link
     * them.
     *
     * <p>What was found is given with what it was asked: the analysis and its version, the document it
     * ran over with the hashes that identify it, and the form it ran with.</p>
     *
     * @param id the id of the analysis
     * @param form the filled in form as json, absent or empty to run the analysis with no options
     */
    @GetMapping(value = "/analysis/{id}/json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String,Object> analysisResult(@PathVariable("id") String id,
                                             @RequestParam(value = "form", required = false) String form)
            throws ServiceUnavailableException {
        LOGGER.debug("GET /analysis/{}/json", id);
        Analysis analysis = analysisById(id);
        SbomCopy sbom = document();
        Map<String,Object> filled = form(form);
        Result result = analysis.analyse(sbom, filled);
        Map<String,Object> described = new LinkedHashMap<>();
        Map<String,Object> ran = new LinkedHashMap<>();
        ran.put("id", analysis.id());
        ran.put("version", analysis.getVersion().toString());
        described.put("analysis", ran);
        Map<String,Object> document = new LinkedHashMap<>();
        document.put("id", sbom.getId());
        document.put("source", sbom.getSource());
        document.put("hash", sbom.getHashes());
        described.put("sbom", document);
        described.put("form", filled);
        described.put("summary", result.summary());
        described.put("findings", result.findings());
        return described;
    }

    /** The SBOM an analysis is run over: a copy of the one that is loaded. */
    private SbomCopy document() {
        // read the document once: an analysis is promised an SBOM, so it must not see the null that a
        // concurrent upload or delete would leave between a check and a second call
        Sbom sbom = service.getSbom();
        if (sbom == null) {
            throw new NoSbomException();
        }
        return SbomCopy.of(sbom);
    }

    /** The analysis with this id, among the ones in use. */
    private Analysis analysisById(String id) {
        for (Analysis analysis : services.analysisProviders()) {
            if (analysis.id().equals(id)) {
                return analysis;
            }
        }
        throw new NotFoundException("analysis", id);
    }

    /** The form a request states, as the map the analysis is asked with. */
    private Map<String,Object> form(String form) {
        if (form == null || form.isBlank()) {
            return Map.of();
        }
        try {
            JsonNode parsed = MAPPER.readTree(form);
            if (!parsed.isObject()) {
                throw new BadRequestException("the form is not a json object: " + form);
            }
            return MAPPER.convertValue(parsed, new TypeReference<Map<String,Object>>() {});
        }
        catch (JsonProcessingException notJson) {
            throw new BadRequestException("the form is not json: " + notJson.getOriginalMessage());
        }
        catch (IllegalArgumentException notAMap) {
            throw new BadRequestException("the form cannot be read: " + notAMap.getMessage());
        }
    }

    // ---------------------------------------------------------------- links

    /**
     * The component link API: returns the page of the component with the id given in the path -- the site
     * of the project, or the page of the package in the repository its purl names.
     *
     * <p>The response is the url as plain text. There is no url for every component: a component the
     * document says nothing about and whose id is a CPE or was generated by sbomble has none, and neither
     * has a package published in a repository sbomble does not know how to address. The answer is 404 in
     * those cases -- a link that is guessed is worse than no link.</p>
     *
     * <p>An id that is not part of the SBOM that is loaded is answered as well, from the id alone. This
     * makes the three link endpoints useful on their own, and they are the one part of the API that also
     * works while the server is empty.</p>
     */
    @GetMapping(value = "/componentlink/**", produces = "text/plain;charset=UTF-8")
    public String componentLink(HttpServletRequest request) {
        String id = Requests.id(request, "/componentlink/");
        LOGGER.debug("GET /componentlink/{}", id);
        if (id == null) {
            throw new NotFoundException("component link", "<missing id>");
        }
        Component component = service.getIndex().getComponent(id);
        String url = component == null ? links.forComponentId(id) : links.forComponent(component);
        if (url == null) {
            LOGGER.debug("GET /componentlink/{} : there is no url for this component", id);
            throw new NotFoundException("component link", id);
        }
        return url;
    }

    /**
     * The vulnerability link API: returns the record of the vulnerability with the id given in the path,
     * in the database that reported it or in the database its id belongs to. 404 if there is none, see
     * {@link #componentLink(HttpServletRequest)}.
     */
    @GetMapping(value = "/vulnerabilitylink/**", produces = "text/plain;charset=UTF-8")
    public String vulnerabilityLink(HttpServletRequest request) {
        String id = Requests.id(request, "/vulnerabilitylink/");
        LOGGER.debug("GET /vulnerabilitylink/{}", id);
        if (id == null) {
            throw new NotFoundException("vulnerability link", "<missing id>");
        }
        Vulnerability vulnerability = service.getIndex().getVulnerability(id);
        String url = vulnerability == null ? links.forVulnerabilityId(id)
                                           : links.forVulnerability(vulnerability);
        if (url == null) {
            LOGGER.debug("GET /vulnerabilitylink/{} : there is no url for this vulnerability", id);
            throw new NotFoundException("vulnerability link", id);
        }
        return url;
    }

    /**
     * The license link API: returns the page the license with the short name given in the path is defined
     * on. 404 if the license is not a known one, see {@link #componentLink(HttpServletRequest)}.
     */
    @GetMapping(value = "/licenselink/**", produces = "text/plain;charset=UTF-8")
    public String licenseLink(HttpServletRequest request) {
        String id = Requests.id(request, "/licenselink/");
        LOGGER.debug("GET /licenselink/{}", id);
        if (id == null) {
            throw new NotFoundException("license link", "<missing id>");
        }
        License license = service.getIndex().getLicense(id);
        String url = license == null ? links.forLicenseId(id) : links.forLicense(license);
        if (url == null) {
            LOGGER.debug("GET /licenselink/{} : there is no url for this license", id);
            throw new NotFoundException("license link", id);
        }
        return url;
    }

    // ---------------------------------------------------------------- the SBOM

    /** The metadata of the SBOM that is currently loaded. */
    @GetMapping("/sbom")
    public Map<String,Object> sbom() {
        LOGGER.debug("GET /sbom");
        if (service.isEmpty()) {
            throw new NoSbomException();
        }
        return Nodes.sbom(service.getSbom());
    }

    /**
     * Imports an SBOM, replacing the one that is currently loaded: either as a multipart upload (parameter
     * <code>file</code>), or as the body of the request. The server views one SBOM at a time, so exactly
     * one document is expected.
     */
    @PostMapping("/sbom")
    public ResponseEntity<Object> importSbom(
            @RequestParam(value = "file", required = false) MultipartFile[] files,
            HttpServletRequest request) throws SBOMParseException, IOException {
        LOGGER.debug("POST /sbom");
        Sbom imported;
        if (files != null && files.length > 0) {
            List<MultipartFile> documents = new ArrayList<>();
            for (MultipartFile file : files) {
                if (file != null && !file.isEmpty()) {
                    documents.add(file);
                }
            }
            if (documents.isEmpty()) {
                throw new SBOMParseException("the request does not contain an SBOM");
            }
            if (documents.size() > 1) {
                throw new SBOMParseException("the request contains " + documents.size() + " documents, "
                        + "but the server views one SBOM at a time");
            }
            MultipartFile file = documents.get(0);
            String name = file.getOriginalFilename() == null ? "upload" : file.getOriginalFilename();
            imported = service.load(file.getBytes(), name);
        } else {
            String name = request.getParameter("name");
            imported = service.load(request.getInputStream(), name == null ? "upload" : name);
        }
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("imported", Nodes.sbom(imported));
        LOGGER.debug("POST /sbom imported {}", imported.getId());
        return ResponseEntity.status(HttpStatus.CREATED).body((Object) result);
    }

    /** Removes the SBOM that is currently loaded. */
    @DeleteMapping("/sbom")
    public ResponseEntity<Object> clear() {
        LOGGER.debug("DELETE /sbom");
        service.clear();
        return ResponseEntity.noContent().build();
    }

    // ---------------------------------------------------------------- error handling

    @ExceptionHandler(NoSbomException.class)
    public ResponseEntity<Object> handleNoSbom(NoSbomException x) {
        LOGGER.debug("404: {}", x.getMessage());
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("status", Integer.valueOf(404));
        body.put("error", x.getMessage());
        body.put("state", "empty");
        return ResponseEntity.status(HttpStatus.NOT_FOUND).contentType(MediaType.APPLICATION_JSON).body((Object) body);
    }

    @ExceptionHandler(NotFoundException.class)
    public ResponseEntity<Object> handleNotFound(NotFoundException x) {
        LOGGER.debug("404: {}", x.getMessage());
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("status", Integer.valueOf(404));
        body.put("error", x.getMessage());
        body.put("kind", x.getKind());
        body.put("id", x.getId());
        return ResponseEntity.status(HttpStatus.NOT_FOUND).contentType(MediaType.APPLICATION_JSON).body((Object) body);
    }

    @ExceptionHandler(SBOMParseException.class)
    public ResponseEntity<Object> handleParseException(SBOMParseException x) {
        LOGGER.error("an SBOM could not be imported", x);
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("status", Integer.valueOf(400));
        body.put("error", x.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON).body((Object) body);
    }

    @ExceptionHandler(BadRequestException.class)
    public ResponseEntity<Object> handleBadRequest(BadRequestException x) {
        LOGGER.debug("400: {}", x.getMessage());
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("status", Integer.valueOf(400));
        body.put("error", x.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON).body((Object) body);
    }

    /** A service that was loaded can still become unavailable, which is the service's state, not an error. */
    @ExceptionHandler(ServiceUnavailableException.class)
    public ResponseEntity<Object> handleServiceUnavailable(ServiceUnavailableException x) {
        LOGGER.warn("503: a service is unavailable: {}", x.getMessage());
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("status", Integer.valueOf(503));
        body.put("error", x.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).contentType(MediaType.APPLICATION_JSON).body((Object) body);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Object> handleException(Exception x) {
        LOGGER.error("an error occurred while processing a request", x);
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("status", Integer.valueOf(500));
        body.put("error", x.getMessage() == null ? x.getClass().getName() : x.getMessage());
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).contentType(MediaType.APPLICATION_JSON).body((Object) body);
    }

    // ---------------------------------------------------------------- helpers

    private String query(HttpServletRequest request) {
        String query = request.getParameter("q");
        return query == null || query.trim().isEmpty() ? null : query.trim().toLowerCase(Locale.ROOT);
    }

    private boolean matches(String query, String id, String name) {
        if (query == null) {
            return true;
        }
        if (id != null && id.toLowerCase(Locale.ROOT).contains(query)) {
            return true;
        }
        return name != null && name.toLowerCase(Locale.ROOT).contains(query);
    }

    private Map<String,Object> page(HttpServletRequest request, String key, List<Map<String,Object>> entries) {
        int offset = Math.max(0, Requests.intParameter(request, "offset", 0));
        int limit = Requests.intParameter(request, "limit", properties.getListMaxSize());
        if (limit <= 0 || limit > properties.getListMaxSize()) {
            limit = properties.getListMaxSize();
        }
        int from = Math.min(offset, entries.size());
        int to = Math.min(from + limit, entries.size());
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("total", Integer.valueOf(entries.size()));
        result.put("offset", Integer.valueOf(from));
        result.put("limit", Integer.valueOf(limit));
        result.put(key, entries.subList(from, to));
        return result;
    }
}
