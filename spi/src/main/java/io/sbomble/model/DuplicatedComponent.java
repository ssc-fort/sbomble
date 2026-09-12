/*
 * Copyright Jens Dietrich 2026.
 */
package io.sbomble.model;

/**
 * A component that was imported with an id for which a {@link Component} already exists.
 *
 * <p>Duplicates are not part of the index, they are reachable via the component they duplicate
 * ({@link Component#getDuplicates()}) and they occur in the dependency tree where the SBOM placed
 * them.</p>
 *
 * <p>Vulnerabilities are <em>not</em> attached to duplicates: a vulnerability affects a component, so a
 * vulnerability recorded for a duplicate is attached to the component it duplicates. This keeps
 * vulnerabilities reachable from components only -- in the model, in the dependency tree and in the
 * mermaid figure -- instead of multiplying them by the number of times a document happens to list the
 * same component. Licenses are different: they are recorded per entry, because two entries for the same
 * component can declare different licenses, and that difference is worth seeing.</p>
 *
 * @author jens dietrich
 */
public class DuplicatedComponent extends Component {

    private final Component original;
    private final int duplicateNumber;

    /**
     * Creates a duplicate of the given component and registers it with that component. Duplicate numbers
     * start at 1.
     *
     * @param original the component with the same id that was imported first, must not be a duplicate itself
     */
    public DuplicatedComponent(Component original) {
        super(original.getId());
        if (original.isDuplicate()) {
            throw new IllegalArgumentException("a duplicated component must reference the original component, not another duplicate");
        }
        this.original = original;
        this.duplicateNumber = original.getDuplicates().size() + 1;
        original.registerDuplicate(this);
    }

    /** The component with the same id that was imported first. */
    public Component getOriginal() {
        return original;
    }

    /** The number of this duplicate, starting at 1. */
    public int getDuplicateNumber() {
        return duplicateNumber;
    }

    /**
     * Whether the component this entry duplicates is only used to build or to test the program. A
     * duplicate is the same component listed a second time, so this is not its own property: it is the
     * property of the component, and setting it here sets it there.
     */
    @Override
    public boolean isTest() {
        return original.isTest();
    }

    @Override
    public void setTest(boolean test) {
        original.setTest(test);
    }

    /**
     * The number of occurrences of components with this id. This is a derived property, it is always
     * greater than {@link #getDuplicateNumber()} as it also counts the original component.
     */
    @Override
    public int getDuplicateCount() {
        return original.getDuplicateCount();
    }

    /**
     * Attaches the vulnerability to the component this is a duplicate of, so that vulnerabilities are only
     * ever reachable from components.
     */
    @Override
    public void addVulnerability(Vulnerability vulnerability) {
        original.addVulnerability(vulnerability);
    }

    @Override
    public boolean isDuplicate() {
        return true;
    }

    @Override
    public Component getCanonicalComponent() {
        return original;
    }
}
