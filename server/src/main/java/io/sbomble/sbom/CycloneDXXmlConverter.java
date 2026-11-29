/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.fasterxml.jackson.databind.JsonNode;
import io.sbomble.model.Location;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.InputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Converts the XML serialisation of CycloneDX into the JSON representation of the same document, so that
 * both serialisations can be imported by {@link CycloneDXParser}.
 *
 * <p>The conversion follows the CycloneDX schema: elements that wrap a collection (such as
 * <code>components</code> or <code>hashes</code>) become arrays, attributes and child elements become
 * fields, and text-only elements become values. The special cases where the two serialisations differ
 * (the dependency graph, licenses and properties) are handled explicitly.</p>
 *
 * <p>The document is read with StAX rather than by a document builder, so that the line every element was
 * written on is known: the reader reports a position for each event, and the lines of an element are
 * kept on it as user data ({@link #LOCATION}). The conversion then records, for every object and array it
 * produces, the lines of the element it was made from ({@link Locations}) -- which is what lets a node of
 * the domain model imported from an XML document say where in that document it was defined, exactly as a
 * node imported from JSON does.</p>
 *
 * @author jens dietrich
 */
public final class CycloneDXXmlConverter {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    /** the key the lines of an element are kept under, as user data of the DOM element */
    public static final String LOCATION = "sbomble:location";
    private static final String XMLNS = "http://www.w3.org/2000/xmlns/";
    private static final Pattern SPEC_VERSION = Pattern.compile("cyclonedx.org/schema/bom/([0-9.]+)");

    /** elements that wrap a collection and therefore become arrays */
    private static final Set<String> COLLECTIONS = new HashSet<>();

    static {
        String[] names = {"components", "dependencies", "licenses", "hashes", "externalReferences",
                "properties", "vulnerabilities", "ratings", "advisories", "affects", "references",
                "cwes", "authors", "services", "aliases", "commits", "patches", "resolves", "notes",
                "versions", "compositions", "assemblies", "annotations", "omniborIds", "swhids", "tags",
                "organizations", "individuals", "occurrences", "frames"};
        for (String name : names) {
            COLLECTIONS.add(name);
        }
    }

    private CycloneDXXmlConverter() {}

    /**
     * Parses an XML document into a DOM, with the resolution of external entities and of document type
     * declarations disabled.
     *
     * <p>The tree is built from a StAX stream rather than by a document builder, because a document
     * builder does not say where anything was: the reader reports a position for every event, and the
     * first and the last line of each element are kept on it as the user data {@link #LOCATION}, an
     * <code>int[]</code> of two. Everything else about the tree is what a document builder would have
     * produced -- elements, attributes and text, namespace aware.</p>
     *
     * <p>A line is the line of the tag itself: the start tag for the first line, the end tag for the
     * last, and both are the same line for an element written on one line or closed in its start tag.
     * A start tag spread over several lines is reported at the line the reader is on when it has read
     * it, which is the last of them.</p>
     */
    public static Document parseXml(InputStream input) throws SBOMParseException {
        XMLStreamReader reader = null;
        try {
            XMLInputFactory factory = XMLInputFactory.newInstance();
            factory.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
            factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);
            factory.setProperty(XMLInputFactory.IS_COALESCING, Boolean.TRUE);
            reader = factory.createXMLStreamReader(input);
            return build(reader, newDocument());
        } catch (XMLStreamException | ParserConfigurationException x) {
            throw new SBOMParseException("cannot parse XML document", x);
        } finally {
            close(reader);
        }
    }

    /** An empty, namespace aware DOM document for the tree that is read from the stream. */
    private static Document newDocument() throws ParserConfigurationException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setExpandEntityReferences(false);
        factory.setXIncludeAware(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.newDocument();
    }

    /** Builds the DOM from the stream, keeping the lines of every element on the element. */
    private static Document build(XMLStreamReader reader, Document document) throws XMLStreamException {
        Deque<Element> open = new ArrayDeque<>();
        while (reader.hasNext()) {
            int event = reader.next();
            if (event == XMLStreamConstants.START_ELEMENT) {
                Element element = document.createElementNS(reader.getNamespaceURI(), qualifiedName(reader));
                for (int i = 0; i < reader.getAttributeCount(); i++) {
                    element.setAttributeNS(reader.getAttributeNamespace(i),
                            attributeName(reader, i), reader.getAttributeValue(i));
                }
                int line = line(reader);
                element.setUserData(LOCATION, new int[] {line, line}, null);
                if (open.isEmpty()) {
                    document.appendChild(element);
                } else {
                    open.peek().appendChild(element);
                }
                open.push(element);
            } else if (event == XMLStreamConstants.END_ELEMENT) {
                Element element = open.poll();
                if (element != null) {
                    int[] lines = (int[]) element.getUserData(LOCATION);
                    if (lines != null) {
                        element.setUserData(LOCATION,
                                new int[] {lines[0], Math.max(lines[0], line(reader))}, null);
                    }
                }
            } else if ((event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA)
                       && !open.isEmpty()) {
                open.peek().appendChild(document.createTextNode(reader.getText()));
            }
        }
        return document;
    }

    /** The lines an element was written on, null if they are not known. */
    static Location locationOf(Element element) {
        Object lines = element == null ? null : element.getUserData(LOCATION);
        if (!(lines instanceof int[])) {
            return null;
        }
        int[] range = (int[]) lines;
        if (range.length != 2 || range[0] < 1 || range[1] < range[0]) {
            return null;
        }
        return new Location(range[0], range[1]);
    }

    private static int line(XMLStreamReader reader) {
        javax.xml.stream.Location location = reader.getLocation();
        return location == null ? -1 : location.getLineNumber();
    }

    private static String qualifiedName(XMLStreamReader reader) {
        String prefix = reader.getPrefix();
        String name = reader.getLocalName();
        return prefix == null || prefix.isEmpty() ? name : prefix + ":" + name;
    }

    private static String attributeName(XMLStreamReader reader, int index) {
        String prefix = reader.getAttributePrefix(index);
        String name = reader.getAttributeLocalName(index);
        return prefix == null || prefix.isEmpty() ? name : prefix + ":" + name;
    }

    private static void close(XMLStreamReader reader) {
        if (reader != null) {
            try {
                reader.close();
            } catch (XMLStreamException x) {
                // nothing can be done about a reader that will not close, and the document was read
            }
        }
    }

    /**
     * Converts a CycloneDX XML document into the equivalent JSON representation.
     *
     * @throws SBOMParseException if this is not a CycloneDX document
     */
    public static JsonNode convert(Document document) throws SBOMParseException {
        return convert(document, Locations.NONE);
    }

    /**
     * Converts a CycloneDX XML document into the equivalent JSON representation, recording for every
     * object and array of the result the lines of the element it was made from, so that what is imported
     * from an XML document knows where in that document it was written.
     *
     * @param document the document, as {@link #parseXml(InputStream)} read it -- the lines are taken
     *        from the user data that parser leaves on the elements
     * @param locations the index the positions are recorded in
     * @throws SBOMParseException if this is not a CycloneDX document
     */
    public static JsonNode convert(Document document, Locations locations) throws SBOMParseException {
        if (document == null || document.getDocumentElement() == null) {
            throw new SBOMParseException("empty XML document");
        }
        Element root = document.getDocumentElement();
        if (!"bom".equals(name(root))) {
            throw new SBOMParseException("not a CycloneDX XML document, the root element is " + name(root));
        }
        JsonNode converted = convertElement(root, locations);
        if (!converted.isObject()) {
            throw new SBOMParseException("not a CycloneDX XML document");
        }
        ObjectNode bom = (ObjectNode) converted;
        bom.put("bomFormat", "CycloneDX");
        if (!bom.has("specVersion")) {
            String namespace = root.getNamespaceURI();
            if (namespace != null) {
                Matcher matcher = SPEC_VERSION.matcher(namespace);
                if (matcher.find()) {
                    bom.put("specVersion", matcher.group(1));
                }
            }
        }
        return bom;
    }

    /** Converts an element, and records the lines it was written on for what it converts to. */
    private static JsonNode convertElement(Element element, Locations locations) {
        JsonNode converted = convertElement0(element, locations);
        locations.record(converted, locationOf(element));
        return converted;
    }

    private static JsonNode convertElement0(Element element, Locations locations) {
        List<Element> children = childElements(element);
        String elementName = name(element);
        if (children.isEmpty()) {
            return convertLeaf(element, elementName);
        }
        if (COLLECTIONS.contains(elementName)) {
            return convertCollection(element, elementName, children, locations);
        }
        ObjectNode object = NODES.objectNode();
        addAttributes(element, object);
        Map<String,List<Element>> grouped = new LinkedHashMap<>();
        for (Element child : children) {
            String childName = name(child);
            List<Element> group = grouped.get(childName);
            if (group == null) {
                group = new ArrayList<>();
                grouped.put(childName, group);
            }
            group.add(child);
        }
        for (Map.Entry<String,List<Element>> entry : grouped.entrySet()) {
            List<Element> group = entry.getValue();
            if (group.size() == 1) {
                object.set(entry.getKey(), convertElement(group.get(0), locations));
            } else {
                ArrayNode array = NODES.arrayNode();
                for (Element child : group) {
                    array.add(convertElement(child, locations));
                }
                object.set(entry.getKey(), array);
            }
        }
        String text = text(element);
        if (!text.isEmpty()) {
            object.put("content", text);
        }
        return object;
    }

    private static JsonNode convertLeaf(Element element, String elementName) {
        String text = text(element);
        NamedNodeMap attributes = element.getAttributes();
        boolean hasAttributes = false;
        for (int i = 0; i < attributes.getLength(); i++) {
            if (!isNamespaceDeclaration((Attr) attributes.item(i))) {
                hasAttributes = true;
                break;
            }
        }
        if (!hasAttributes) {
            // built rather than taken from the factory: the factory shares the node it returns for the
            // empty string, and a shared node cannot carry a position of its own
            return new TextNode(text);
        }
        ObjectNode object = NODES.objectNode();
        addAttributes(element, object);
        if (!text.isEmpty()) {
            // in the JSON serialisation the text of a property is its "value", for all other elements
            // (such as hashes) it is the "content"
            object.put("property".equals(elementName) ? "value" : "content", text);
        }
        return object;
    }

    private static JsonNode convertCollection(Element element, String elementName, List<Element> children,
                                              Locations locations) {
        ArrayNode array = NODES.arrayNode();
        if ("dependencies".equals(elementName)) {
            for (Element child : children) {
                JsonNode dependency = convertDependency(child);
                locations.record(dependency, locationOf(child));
                array.add(dependency);
            }
            return array;
        }
        if ("licenses".equals(elementName)) {
            for (Element child : children) {
                ObjectNode wrapper = NODES.objectNode();
                wrapper.set(name(child), convertElement(child, locations));
                // the entry of the licenses array is where the document declares this license, and in the
                // XML serialisation that is the element the wrapper was made for
                locations.record(wrapper, locationOf(child));
                array.add(wrapper);
            }
            return array;
        }
        for (Element child : children) {
            array.add(convertElement(child, locations));
        }
        return array;
    }

    /** &lt;dependency ref="a"&gt;&lt;dependency ref="b"/&gt;&lt;/dependency&gt; becomes {ref:a, dependsOn:[b]} */
    private static JsonNode convertDependency(Element element) {
        ObjectNode object = NODES.objectNode();
        String ref = element.getAttribute("ref");
        if (ref != null && !ref.isEmpty()) {
            object.put("ref", ref);
        }
        ArrayNode dependsOn = NODES.arrayNode();
        for (Element child : childElements(element)) {
            String childRef = child.getAttribute("ref");
            if (childRef != null && !childRef.isEmpty()) {
                dependsOn.add(childRef);
            }
        }
        if (dependsOn.size() > 0) {
            object.set("dependsOn", dependsOn);
        }
        return object;
    }

    private static void addAttributes(Element element, ObjectNode object) {
        NamedNodeMap attributes = element.getAttributes();
        for (int i = 0; i < attributes.getLength(); i++) {
            Attr attribute = (Attr) attributes.item(i);
            if (isNamespaceDeclaration(attribute)) {
                continue;
            }
            String attributeName = attribute.getLocalName() == null ? attribute.getName() : attribute.getLocalName();
            object.put(attributeName, attribute.getValue());
        }
    }

    private static boolean isNamespaceDeclaration(Attr attribute) {
        return XMLNS.equals(attribute.getNamespaceURI()) || "xmlns".equals(attribute.getName())
               || attribute.getName().startsWith("xmlns:");
    }

    private static List<Element> childElements(Element element) {
        List<Element> children = new ArrayList<>();
        NodeList nodes = element.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            org.w3c.dom.Node node = nodes.item(i);
            if (node instanceof Element) {
                children.add((Element) node);
            }
        }
        return children;
    }

    private static String text(Element element) {
        StringBuilder builder = new StringBuilder();
        NodeList nodes = element.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            org.w3c.dom.Node node = nodes.item(i);
            if (node.getNodeType() == org.w3c.dom.Node.TEXT_NODE
                || node.getNodeType() == org.w3c.dom.Node.CDATA_SECTION_NODE) {
                builder.append(node.getNodeValue());
            }
        }
        return builder.toString().trim();
    }

    private static String name(Element element) {
        return element.getLocalName() == null ? element.getNodeName() : element.getLocalName();
    }
}
