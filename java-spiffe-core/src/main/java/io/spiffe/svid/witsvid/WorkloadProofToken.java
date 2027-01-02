package io.spiffe.svid.witsvid;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.WitSvidException;
import org.apache.commons.lang3.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.Objects;

/**
 * Creates and verifies Workload Proof Tokens (WPT). A workload sends one with its WIT-SVID, to prove that it holds the
 * private key of that WIT-SVID.
 * <p>
 * Implements version 02 of the <a href="https://datatracker.ietf.org/doc/draft-ietf-wimse-wpt/">WPT draft</a>, which
 * can still change.
 */
public final class WorkloadProofToken {

    private static final String HEADER_TYP_WPT = "wpt+jwt";

    // The draft asks for minutes or seconds. These are the same as in go-spiffe.
    private static final Duration DEFAULT_LIFETIME = Duration.ofSeconds(60);
    private static final Duration MIN_LIFETIME = Duration.ofSeconds(1);
    private static final Duration MAX_LIFETIME = Duration.ofMinutes(5);

    // Difference allowed between the clocks of the sender and the receiver, the same as in go-spiffe.
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(10);

    // 128 random bits, as the draft suggests.
    private static final int ID_BYTES = 16;

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final ProofReplayCache ACCEPT_REPEATED_PROOFS = (sender, proofId, expiry) -> true;

    private WorkloadProofToken() {
    }

    /**
     * Creates a proof for one request, signed with the private key of the WIT-SVID. It expires after 60 seconds.
     * <p>
     * Create a new proof for each request, and do not log it: until it expires, whoever has both the proof and the
     * WIT-SVID could send them again to the same audience.
     *
     * @param witSvid  the WIT-SVID of this workload, which is sent with the proof
     * @param audience the receiver of the request: normally its URI, without query or fragment
     * @return the proof in JWS compact serialization
     * @throws WitSvidException if the WIT-SVID has expired, or the proof cannot be signed
     */
    public static String create(WitSvidWithKey witSvid, String audience) throws WitSvidException {
        return create(witSvid, audience, DEFAULT_LIFETIME);
    }

    /**
     * Creates a proof for one request, like {@link #create(WitSvidWithKey, String)}, that expires after the given time.
     * <p>
     * Keep it as short as possible: a stolen proof can be used until it expires.
     *
     * @param witSvid  the WIT-SVID of this workload, which is sent with the proof
     * @param audience the receiver of the request: normally its URI, without query or fragment
     * @param lifetime how long the proof is valid, from 1 second to 5 minutes
     * @return the proof in JWS compact serialization
     * @throws WitSvidException if the WIT-SVID has expired, or the proof cannot be signed
     */
    public static String create(WitSvidWithKey witSvid, String audience, Duration lifetime) throws WitSvidException {
        return create(witSvid, audience, lifetime, Clock.systemUTC());
    }

    static String create(WitSvidWithKey witSvidWithKey, String audience, Duration lifetime, Clock clock)
            throws WitSvidException {
        Objects.requireNonNull(witSvidWithKey, "witSvid must not be null");
        Objects.requireNonNull(lifetime, "lifetime must not be null");
        requireAudience(audience);
        if (lifetime.compareTo(MIN_LIFETIME) < 0 || lifetime.compareTo(MAX_LIFETIME) > 0) {
            throw new IllegalArgumentException("lifetime must be between 1 second and 5 minutes, got " + lifetime);
        }

        final WitSvid witSvid = witSvidWithKey.getWitSvid();
        final Instant now = clock.instant();
        if (!witSvid.getExpiry().isAfter(now)) {
            throw new WitSvidException("Cannot create a proof for a WIT-SVID that has expired");
        }

        final JWSHeader header = new JWSHeader.Builder(witSvid.getPublicKeyAlgorithm())
                .type(new JOSEObjectType(HEADER_TYP_WPT)).build();
        final JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .audience(audience)
                .expirationTime(Date.from(now.plus(lifetime)))
                .jwtID(newId())
                .claim("wth", hash(witSvid.getToken()))
                .build();

        final SignedJWT proof = new SignedJWT(header, claims);
        try {
            proof.sign(newSigner(witSvidWithKey.getPrivateKey()));
        } catch (JOSEException e) {
            throw new WitSvidException("Unable to sign the proof of the WIT-SVID", e);
        }
        return proof.serialize();
    }

    /**
     * Authenticates the sender of a request: validates its WIT-SVID, and verifies the proof that it holds the private
     * key of that WIT-SVID.
     * <p>
     * The audience must be equal to the one in the proof. Take its host from the configuration of this workload, never
     * from the request, because the sender controls the 'Host' header.
     * <p>
     * This does not detect a proof that is sent twice: for that, use
     * {@link #verify(String, String, String, BundleSource, ProofReplayCache)}. It does not decide what the sender is
     * allowed to do either.
     *
     * @param witToken        the WIT-SVID received with the request, in JWS compact serialization
     * @param proofToken      the proof received with the request, in JWS compact serialization
     * @param audience        the audience that identifies this receiver: normally the URI of the request, without query
     *                        or fragment
     * @param witBundleSource a {@link BundleSource} that provides the WIT authorities to validate the WIT-SVID
     * @return the WIT-SVID of the sender
     * @throws WitSvidException           if the WIT-SVID or the proof is not valid
     * @throws BundleNotFoundException    if there is no bundle for the trust domain of the WIT-SVID
     * @throws AuthorityNotFoundException if the bundle does not have the authority that signed the WIT-SVID
     */
    public static WitSvid verify(
            String witToken, String proofToken, String audience, BundleSource<WitBundle> witBundleSource)
            throws WitSvidException, BundleNotFoundException, AuthorityNotFoundException {
        return verify(witToken, proofToken, audience, witBundleSource, ACCEPT_REPEATED_PROOFS);
    }

    /**
     * Authenticates the sender of a request, like {@link #verify(String, String, String, BundleSource)}, and rejects a
     * proof that was already used.
     * <p>
     * An exception thrown by the cache is not caught, and the proof must not be accepted.
     *
     * @param witToken        the WIT-SVID received with the request, in JWS compact serialization
     * @param proofToken      the proof received with the request, in JWS compact serialization
     * @param audience        the audience that identifies this receiver: normally the URI of the request, without query
     *                        or fragment
     * @param witBundleSource a {@link BundleSource} that provides the WIT authorities to validate the WIT-SVID
     * @param replayCache     remembers the proofs that were already used. Use the same one for every request
     * @return the WIT-SVID of the sender
     * @throws WitSvidException           if the WIT-SVID or the proof is not valid, or the proof was already used
     * @throws BundleNotFoundException    if there is no bundle for the trust domain of the WIT-SVID
     * @throws AuthorityNotFoundException if the bundle does not have the authority that signed the WIT-SVID
     */
    public static WitSvid verify(String witToken, String proofToken, String audience,
                                 BundleSource<WitBundle> witBundleSource, ProofReplayCache replayCache)
            throws WitSvidException, BundleNotFoundException, AuthorityNotFoundException {
        return verify(witToken, proofToken, audience, witBundleSource, replayCache, Clock.systemUTC());
    }

    // The clock is only used for the proof.
    static WitSvid verify(String witToken, String proofToken, String audience,
                          BundleSource<WitBundle> witBundleSource, ProofReplayCache replayCache, Clock clock)
            throws WitSvidException, BundleNotFoundException, AuthorityNotFoundException {
        Objects.requireNonNull(proofToken, "proofToken must not be null");
        Objects.requireNonNull(replayCache, "replayCache must not be null");
        requireAudience(audience);

        // Until the WIT-SVID is validated, its public key cannot be trusted.
        final WitSvid witSvid = WitSvid.parseAndValidate(witToken, witBundleSource);

        final SignedJWT proof = parseProof(proofToken);
        validateHeader(proof.getHeader(), witSvid);
        verifySignature(proof, witSvid);
        final JWTClaimsSet claims = parseClaims(proof);
        validateClaims(claims, witSvid, audience, clock.instant());

        // This is the last check, so that only valid proofs are recorded.
        rejectRepeatedProof(claims, witSvid, replayCache);
        return witSvid;
    }

    private static void requireAudience(final String audience) {
        Objects.requireNonNull(audience, "audience must not be null");
        if (StringUtils.isBlank(audience)) {
            throw new IllegalArgumentException("audience must not be blank");
        }
    }

    private static SignedJWT parseProof(final String proofToken) throws WitSvidException {
        try {
            return SignedJWT.parse(proofToken);
        } catch (ParseException | RuntimeException e) {
            throw new WitSvidException("Unable to parse the proof", e);
        }
    }

    private static void validateHeader(final JWSHeader header, final WitSvid witSvid) throws WitSvidException {
        if (header.getType() == null || !HEADER_TYP_WPT.equals(header.getType().getType())) {
            throw new WitSvidException(
                    String.format("Proof header 'typ' must be '%s', got '%s'", HEADER_TYP_WPT, header.getType()));
        }
        if (!witSvid.getPublicKeyAlgorithm().equals(header.getAlgorithm())) {
            throw new WitSvidException(String.format("Proof header 'alg' must be '%s', as in the WIT-SVID, got '%s'",
                    witSvid.getPublicKeyAlgorithm(), header.getAlgorithm()));
        }
    }

    private static void verifySignature(final SignedJWT proof, final WitSvid witSvid) throws WitSvidException {
        final boolean verified;
        try {
            verified = proof.verify(WitSvid.newVerifier(witSvid.getPublicKey()));
        } catch (JOSEException e) {
            throw new WitSvidException("Error verifying the signature of the proof", e);
        }
        if (!verified) {
            throw new WitSvidException("Proof signature invalid: it was not signed with the key of the WIT-SVID");
        }
    }

    private static JWTClaimsSet parseClaims(final SignedJWT proof) throws WitSvidException {
        try {
            return proof.getJWTClaimsSet();
        } catch (ParseException | RuntimeException e) {
            throw new WitSvidException("Unable to parse the claims of the proof", e);
        }
    }

    private static void validateClaims(
            final JWTClaimsSet claims, final WitSvid witSvid, final String audience, final Instant now)
            throws WitSvidException {
        if (!hash(witSvid.getToken()).equals(claims.getClaim("wth"))) {
            throw new WitSvidException("Proof claim 'wth' does not match the WIT-SVID");
        }
        if (!Collections.singletonList(audience).equals(claims.getAudience())) {
            throw new WitSvidException(
                    String.format("Proof audience must be '%s', got %s", audience, claims.getAudience()));
        }
        validateTimes(claims, now);
        if (StringUtils.isBlank(claims.getJWTID())) {
            throw new WitSvidException("Proof missing 'jti' claim");
        }
        rejectHashesOfOtherTokens(claims);
    }

    private static void validateTimes(final JWTClaimsSet claims, final Instant now) throws WitSvidException {
        if (claims.getExpirationTime() == null) {
            throw new WitSvidException("Proof missing expiration claim");
        }
        final Instant expiry = claims.getExpirationTime().toInstant();
        if (expiry.plus(CLOCK_SKEW).isBefore(now)) {
            throw new WitSvidException("Proof has expired");
        }
        if (expiry.isAfter(now.plus(MAX_LIFETIME).plus(CLOCK_SKEW))) {
            throw new WitSvidException("Proof expires too far in the future");
        }
        final Date notBefore = claims.getNotBeforeTime();
        if (notBefore != null && notBefore.toInstant().isAfter(now.plus(CLOCK_SKEW))) {
            throw new WitSvidException("Proof is not yet valid");
        }
    }

    // These claims bind the proof to other tokens of the request. This class does not receive those tokens, so it
    // cannot check the hashes, and ignoring them would let the caller believe that the tokens were checked.
    private static void rejectHashesOfOtherTokens(final JWTClaimsSet claims) throws WitSvidException {
        for (String claim : new String[]{"tth", "oth"}) {
            if (claims.getClaims().containsKey(claim)) {
                throw new WitSvidException(String.format("Proof claim '%s' is not supported", claim));
            }
        }
    }

    // The proof is accepted until its expiration plus the clock skew, so it must be remembered for the same time.
    private static void rejectRepeatedProof(
            final JWTClaimsSet claims, final WitSvid witSvid, final ProofReplayCache replayCache)
            throws WitSvidException {
        final Instant acceptedUntil = claims.getExpirationTime().toInstant().plus(CLOCK_SKEW);
        if (!replayCache.addIfNew(witSvid.getSpiffeId(), claims.getJWTID(), acceptedUntil)) {
            throw new WitSvidException("Proof was already used");
        }
    }

    // The value of the 'wth' claim, which binds the proof to one WIT-SVID.
    static String hash(final String witToken) {
        try {
            final MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return Base64URL.encode(sha256.digest(witToken.getBytes(StandardCharsets.US_ASCII))).toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Every Java platform must support SHA-256", e);
        }
    }

    private static String newId() {
        final byte[] id = new byte[ID_BYTES];
        RANDOM.nextBytes(id);
        return Base64URL.encode(id).toString();
    }

    // WitSvidWithKey only accepts EC and RSA keys.
    private static JWSSigner newSigner(final PrivateKey privateKey) throws JOSEException {
        if (privateKey instanceof ECPrivateKey) {
            return new ECDSASigner((ECPrivateKey) privateKey);
        }
        return new RSASSASigner(privateKey);
    }
}
