/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The domain model of one SBOM document: the document, and the registries of the nodes created while
 * importing it.
 *
 * <p>The registries implement the deduplication rules: the first component imported for an id becomes a
 * {@link Component}, every further component imported with the same id becomes a
 * {@link DuplicatedComponent} associated with that component. Vulnerabilities and licenses are shared
 * (not duplicated) -- a vulnerability or license that occurs several times is the same node.</p>
 *
 * <p>A domain model represents exactly one SBOM. Deduplication is therefore scoped to a document, and a
 * duplicated component always means that <em>this</em> document lists a component more than once -- which
 * is a defect of the document, and not the ordinary situation of two documents describing the same
 * component. Import another document into another model.</p>
 *
 * <p>Instances are not thread safe, access is synchronised by the service that owns the model.</p>
 *
 * @author jens dietrich
 */
public class DomainModel {

    private final Map<String,Component> components = new LinkedHashMap<>();
    private final List<DuplicatedComponent> duplicatedComponents = new ArrayList<>();
    private final Map<String,Vulnerability> vulnerabilities = new LinkedHashMap<>();
    private final Map<String,License> licenses = new LinkedHashMap<>();
    private final Diagnostics diagnostics = new Diagnostics();
    private Sbom sbom;

    /**
     * Imports a component with the given id: creates a new {@link Component} if the id is unknown,
     * a {@link DuplicatedComponent} otherwise.
     *
     * <p>A generated id is the exception: it is not an identity, it only says that the document gave this
     * component neither a purl nor a CPE. Two such components are two components even when they have the
     * same name, so a generated id that is taken is made unique rather than treated as a duplicate --
     * otherwise a document whose root and whose first module are both called "pom.xml" would collapse
     * into one component and take the whole dependency tree with it.</p>
     */
    public Component importComponent(String id) {
        if (Ids.isPseudoId(id)) {
            Component component = new Component(uniqueId(id));
            components.put(component.getId(), component);
            return component;
        }
        Component existing = components.get(id);
        if (existing == null) {
            Component component = new Component(id);
            components.put(id, component);
            return component;
        }
        if (existing.isPlaceholder()) {
            // the component was only known as the target of a reference so far, this is its first import
            existing.setPlaceholder(false);
            return existing;
        }
        DuplicatedComponent duplicate = new DuplicatedComponent(existing);
        duplicatedComponents.add(duplicate);
        return duplicate;
    }

    /** Makes a generated id unique by numbering it, the second one becomes "...:2". */
    private String uniqueId(String id) {
        if (!components.containsKey(id)) {
            return id;
        }
        for (int number = 2; ; number++) {
            String candidate = id + ":" + number;
            if (!components.containsKey(candidate)) {
                return candidate;
            }
        }
    }

    /**
     * Looks up the component for an id, creating it if it does not exist yet. Used to resolve references
     * (such as dependency relationships) -- unlike {@link #importComponent(String)} this never creates a
     * duplicate.
     */
    public Component resolveComponent(String id) {
        Component existing = components.get(id);
        if (existing != null) {
            return existing;
        }
        Component component = new Component(id);
        component.setPlaceholder(true);
        components.put(id, component);
        report(new Diagnostic(Diagnostic.Level.RECOVERED, "component.placeholder",
                "the reference " + id + " names a component the document does not declare, a placeholder "
                        + "component was created for it and the relationship kept", id, null));
        return component;
    }

    public Component getComponent(String id) {
        return components.get(id);
    }

    public boolean hasComponent(String id) {
        return components.containsKey(id);
    }

    /** Looks up or creates the vulnerability with the given id. */
    public Vulnerability resolveVulnerability(String id) {
        Vulnerability existing = vulnerabilities.get(id);
        if (existing != null) {
            return existing;
        }
        Vulnerability vulnerability = new Vulnerability(id);
        vulnerabilities.put(id, vulnerability);
        return vulnerability;
    }

    public Vulnerability getVulnerability(String id) {
        return vulnerabilities.get(id);
    }

    /** Looks up or creates the license with the given id (a license short name). */
    public License resolveLicense(String id) {
        License existing = licenses.get(id);
        if (existing != null) {
            return existing;
        }
        License license = new License(id);
        licenses.put(id, license);
        return license;
    }

    public License getLicense(String id) {
        return licenses.get(id);
    }

    /** All components, excluding duplicates, keyed by id. */
    public Map<String,Component> getComponents() {
        return Collections.unmodifiableMap(components);
    }

    public List<DuplicatedComponent> getDuplicatedComponents() {
        return Collections.unmodifiableList(duplicatedComponents);
    }

    public Map<String,Vulnerability> getVulnerabilities() {
        return Collections.unmodifiableMap(vulnerabilities);
    }

    public Map<String,License> getLicenses() {
        return Collections.unmodifiableMap(licenses);
    }

    /** The SBOM this model represents, null if no document has been imported yet. */
    public Sbom getSbom() {
        return sbom;
    }

    /**
     * Sets the SBOM this model represents.
     *
     * @throws IllegalStateException if this model already represents an SBOM -- a domain model holds
     *         exactly one document, so that deduplication stays scoped to a document
     */
    public void setSbom(Sbom sbom) {
        if (this.sbom != null) {
            throw new IllegalStateException("this domain model already represents the SBOM "
                    + this.sbom.getId() + ", import another document into another domain model");
        }
        this.sbom = sbom;
    }

    public boolean isEmpty() {
        return sbom == null;
    }

    /**
     * Records a decision made while importing this document, such as a value that was repaired or a
     * statement that was dropped. See {@link Diagnostic}.
     *
     * @throws IllegalStateException if the import of this document is already complete
     */
    public void report(Diagnostic diagnostic) {
        diagnostics.report(diagnostic);
    }

    /**
     * Every decision reported while importing this document, in the order it was reported.
     *
     * <p>A value the document stated and the model holds unchanged is <em>not</em> reported: the absence
     * of a diagnostic naming a subject means the document was read as written. It does not mean that the
     * field was never looked at.</p>
     */
    public List<Diagnostic> getDiagnostics() {
        return diagnostics.getDiagnostics();
    }

    /** How many diagnostics carry each code, see {@link Diagnostics#countByCode()}. */
    public Map<String,Integer> countByCode() {
        return diagnostics.countByCode();
    }

    /**
     * Accepts no further diagnostic. Called once the import of this document is complete, including the
     * rules that run over the whole graph.
     */
    public void closeDiagnostics() {
        diagnostics.close();
    }
}
