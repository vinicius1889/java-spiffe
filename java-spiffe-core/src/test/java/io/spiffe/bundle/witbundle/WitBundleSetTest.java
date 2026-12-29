package io.spiffe.bundle.witbundle;

import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.TrustDomain;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WitBundleSetTest {

    private static final TrustDomain EXAMPLE = TrustDomain.parse("example.org");
    private static final TrustDomain OTHER = TrustDomain.parse("other.org");

    @Test
    void returnsTheBundleOfEachTrustDomain() throws Exception {
        WitBundle example = bundle(EXAMPLE);
        WitBundle other = bundle(OTHER);

        WitBundleSet set = WitBundleSet.of(Arrays.asList(example, other));

        assertEquals(2, set.getBundles().size());
        assertSame(example, set.getBundleForTrustDomain(EXAMPLE));
        assertSame(other, set.getBundleForTrustDomain(OTHER));
    }

    @Test
    void unknownTrustDomainIsNotFound() {
        WitBundleSet set = WitBundleSet.of(Collections.singletonList(bundle(EXAMPLE)));

        BundleNotFoundException e =
                assertThrows(BundleNotFoundException.class, () -> set.getBundleForTrustDomain(OTHER));
        assertEquals("No WIT bundle for trust domain other.org", e.getMessage());
    }

    @Test
    void laterBundleOfTheSameTrustDomainReplacesTheEarlierOne() throws Exception {
        WitBundle replacement = bundle(EXAMPLE);

        WitBundleSet set = WitBundleSet.of(Arrays.asList(bundle(EXAMPLE), replacement));

        assertEquals(1, set.getBundles().size());
        assertSame(replacement, set.getBundleForTrustDomain(EXAMPLE));
    }

    @Test
    void emptySetHasNoBundles() {
        assertTrue(WitBundleSet.emptySet().getBundles().isEmpty());
    }

    @Test
    void invalidArgumentsAreRejected() {
        WitBundleSet set = WitBundleSet.emptySet();

        assertThrows(NullPointerException.class, () -> WitBundleSet.of(null));
        assertThrows(NullPointerException.class, () -> WitBundleSet.of(Collections.singletonList(null)));
        assertThrows(IllegalArgumentException.class, () -> WitBundleSet.of(Collections.emptyList()));
        assertThrows(NullPointerException.class, () -> set.getBundleForTrustDomain(null));
    }

    @Test
    void returnedBundlesCannotBeModified() {
        WitBundleSet set = WitBundleSet.emptySet();

        assertThrows(UnsupportedOperationException.class,
                () -> set.getBundles().put(EXAMPLE, bundle(EXAMPLE)));
    }

    @Test
    void setsWithEqualBundlesAreEqual() {
        WitBundleSet set = WitBundleSet.of(Collections.singletonList(bundle(EXAMPLE)));
        WitBundleSet same = WitBundleSet.of(Collections.singletonList(bundle(EXAMPLE)));

        assertEquals(set, same);
        assertEquals(set.hashCode(), same.hashCode());
    }

    private static WitBundle bundle(TrustDomain trustDomain) {
        return new WitBundle(trustDomain, Collections.emptyMap());
    }
}
