package io.spiffe.svid.witsvid;

/**
 * Represents a source of WIT-SVIDs of this workload, with their private keys.
 */
public interface WitSvidSource {

    /**
     * Returns the WIT-SVID in the source, with its private key.
     *
     * @return an instance of a {@link WitSvidWithKey}
     */
    WitSvidWithKey getWitSvidWithKey();
}
