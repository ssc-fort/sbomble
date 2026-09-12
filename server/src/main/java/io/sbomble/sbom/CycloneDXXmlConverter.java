/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.sbom;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.JsonNode;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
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
 * @author jens dietrich
 */
public final class CycloneDXXmlConverter {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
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

    /** Parses an XML document, with the resolution of external entities disabled. */
    public static Document parseXml(InputStream input) throws SBOMParseException {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setExpandEntityReferences(false);
            factory.setXIncludeAware(false);
            setFeature(factory, "http://apache.org/xml/features/disallow-doctype-decl", true);
            setFeature(factory, "http://xml.org/sax/features/external-general-entities", false);
            setFeature(factory, "http://xml.org/sax/features/external-parameter-entities", false);
            DocumentBuilder builder = factory.newDocumentBuilder();
            return builder.parse(input);
        } catch (ParserConfigurationException | SAXException | IOException x) {
            throw new SBOMParseException("cannot parse XML document", x);
        }
    }

    private static void setFeature(DocumentBuilderFactory factory, String feature, boolean value) {
        try {
            factory.setFeature(feature, value);
        } catch (ParserConfigurationException x) {
            // the feature is not supported by this parser, this is not fatal
        }
    }

    /**
     * Converts a CycloneDX XML document into the equivalent JSON representation.
     *
     * @throws SBOMParseException if this is not a CycloneDX document
     */
    public static JsonNode convert(Document document) throws SBOMParseException {
        if (document == null || document.getDocumentElement() == null) {
            throw new SBOMParseException("empty XML document");
        }
        Element root = document.getDocumentElement();
        if (!"bom".equals(name(root))) {
            throw new SBOMParseException("not a CycloneDX XML document, the root element is " + name(root));
        }
        JsonNode converted = convertElement(root);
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

    private static JsonNode convertElement(Element element) {
        List<Element> children = childElements(element);
        String elementName = name(element);
        if (children.isEmpty()) {
            return convertLeaf(element, elementName);
        }
        if (COLLECTIONS.contains(elementName)) {
            return convertCollection(element, elementName, children);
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
                object.set(entry.getKey(), convertElement(group.get(0)));
            } else {
                ArrayNode array = NODES.arrayNode();
                for (Element child : group) {
                    array.add(convertElement(child));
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
            return NODES.textNode(text);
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

    private static JsonNode convertCollection(Element element, String elementName, List<Element> children) {
        ArrayNode array = NODES.arrayNode();
        if ("dependencies".equals(elementName)) {
            for (Element child : children) {
                array.add(convertDependency(child));
            }
            return array;
        }
        if ("licenses".equals(elementName)) {
            for (Element child : children) {
                ObjectNode wrapper = NODES.objectNode();
                wrapper.set(name(child), convertElement(child));
                array.add(wrapper);
            }
            return array;
        }
        for (Element child : children) {
            array.add(convertElement(child));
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
