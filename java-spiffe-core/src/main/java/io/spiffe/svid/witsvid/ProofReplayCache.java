package io.spiffe.svid.witsvid;

import io.spiffe.spiffeid.SpiffeId;

import java.time.Instant;

/**
 * Remembers the proofs that were already used, so that {@link WorkloadProofToken} can reject a proof that is sent
 * twice.
 * <p>
 * If the receiver runs as several instances, all of them must share the same storage. Otherwise, a proof used in one
 * instance is accepted again by another.
 */
public interface ProofReplayCache {

    /**
     * Records a proof, if it was not recorded before.
     * <p>
     * It must check and record in a single atomic operation. Otherwise, two requests that arrive at the same time with
     * the same proof could both be accepted. If it cannot check or record the proof, it must throw an exception, so
     * that the proof is not accepted.
     * <p>
     * The proof can be forgotten after its expiry, so that the storage does not grow forever.
     *
     * @param sender  the SPIFFE ID of the sender of the proof
     * @param proofId the ID of the proof, from its 'jti' claim. It is unique only for this sender
     * @param expiry  the time until which the proof must be remembered
     * @return true if the proof is new, or false if it was already recorded
     */
    boolean addIfNew(SpiffeId sender, String proofId, Instant expiry);
}
