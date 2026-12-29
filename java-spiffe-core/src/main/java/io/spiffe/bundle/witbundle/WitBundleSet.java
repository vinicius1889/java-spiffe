package io.spiffe.bundle.witbundle;

import io.spiffe.bundle.BundleSource;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.TrustDomain;

import java.util.Collection;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Represents a set of WIT bundles keyed by trust domain.
 */
public final class WitBundleSet implements BundleSource<WitBundle> {

    private final Map<TrustDomain, WitBundle> bundles;

    private WitBundleSet(final Map<TrustDomain, WitBundle> bundles) {
        this.bundles = new ConcurrentHashMap<>(bundles);
    }

    private WitBundleSet() {
        this.bundles = new ConcurrentHashMap<>();
    }

    /**
     * Creates a WIT bundle set from the list of WIT bundles.
     *
     * @param bundles Collection of {@link WitBundle}
     * @return a {@link WitBundleSet}
     */
    public static WitBundleSet of(Collection<WitBundle> bundles) {
        Objects.requireNonNull(bundles, "bundles must not be null");

        if (bundles.isEmpty()) {
            throw new IllegalArgumentException("WitBundle collection is empty");
        }
        final Map<TrustDomain, WitBundle> bundleMap = new ConcurrentHashMap<>();
        for (WitBundle bundle : bundles) {
            Objects.requireNonNull(bundle, "bundle must not be null");
            bundleMap.put(bundle.getTrustDomain(), bundle);
        }
        return new WitBundleSet(bundleMap);
    }

    /**
     * Creates an empty WIT bundle set.
     *
     * @return a {@link WitBundleSet}
     */
    public static WitBundleSet emptySet() {
        return new WitBundleSet();
    }

    /**
     * Gets the WIT bundle associated to a trust domain.
     *
     * @param trustDomain an instance of a {@link TrustDomain}
     * @return a {@link WitBundle} associated to the given trust domain
     * @throws BundleNotFoundException if no bundle could be found for the given trust domain
     */
    @Override
    public WitBundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");

        WitBundle bundle = bundles.get(trustDomain);
        if (bundle == null) {
            throw new BundleNotFoundException(String.format("No WIT bundle for trust domain %s", trustDomain));
        }
        return bundle;
    }

    /**
     * Returns the map of WIT bundles keyed by trust domain.
     *
     * @return the map of WIT bundles keyed by trust domain
     */
    public Map<TrustDomain, WitBundle> getBundles() {
        return Collections.unmodifiableMap(bundles);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof WitBundleSet)) return false;
        WitBundleSet that = (WitBundleSet) o;
        return Objects.equals(bundles, that.bundles);
    }

    @Override
    public int hashCode() {
        return Objects.hash(bundles);
    }

    @Override
    public String toString() {
        return "WitBundleSet(" +
                "bundles=" + bundles +
                ')';
    }
}
