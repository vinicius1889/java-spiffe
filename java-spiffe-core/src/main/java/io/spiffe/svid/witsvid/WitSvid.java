package io.spiffe.svid.witsvid;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.InvalidSpiffeIdException;
import io.spiffe.exception.WitSvidException;
import io.spiffe.internal.JwtSignatureAlgorithm;
import io.spiffe.spiffeid.SpiffeId;
import org.apache.commons.lang3.StringUtils;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Represents a SPIFFE WIT-SVID: a signed token that binds a SPIFFE ID to a public key of the workload.
 * <p>
 * A WIT-SVID is not a bearer token. A valid one only shows that the trust domain issued it, not that the sender owns
 * it. To authenticate the sender, also verify a proof that it holds the private key of {@link #getPublicKey()}.
 */
public final class WitSvid {

    private static final String HEADER_TYP_WIT = "wit+jwt";

    // Clock skew allowed when checking the 'nbf' claim, the same as in JwtSvid and go-spiffe.
    private static final Duration NOT_BEFORE_LEEWAY = Duration.ofSeconds(60);

    private final SpiffeId spiffeId;
    private final Instant expiry;
    private final PublicKey publicKey;
    private final JWSAlgorithm publicKeyAlgorithm;
    private final Map<String, Object> claims;
    private final String token;

    private WitSvid(SpiffeId spiffeId, Instant expiry, PublicKey publicKey, JWSAlgorithm publicKeyAlgorithm,
                    Map<String, Object> claims, String token) {
        this.spiffeId = spiffeId;
        this.expiry = expiry;
        this.publicKey = publicKey;
        this.publicKeyAlgorithm = publicKeyAlgorithm;
        this.claims = claims;
        this.token = token;
    }

    /**
     * Parses and validates a WIT-SVID, and verifies its signature with the WIT authorities of its trust domain.
     * <p>
     * This does not authenticate the sender of the token: see {@link WitSvid}.
     *
     * @param token           a WIT-SVID in JWS compact serialization
     * @param witBundleSource a {@link BundleSource} that provides the WIT authorities to verify the signature
     * @return an instance of a {@link WitSvid}
     * @throws WitSvidException           if the token is malformed or expired, breaks a rule of the WIT-SVID
     *                                    specification, uses an unsupported algorithm, or its signature is not valid
     * @throws BundleNotFoundException    if there is no bundle for the trust domain of the 'sub' claim
     * @throws AuthorityNotFoundException if the bundle has no authority with the key ID of the 'kid' header
     */
    public static WitSvid parseAndValidate(String token, BundleSource<WitBundle> witBundleSource)
            throws WitSvidException, BundleNotFoundException, AuthorityNotFoundException {
        Objects.requireNonNull(token, "token must not be null");
        Objects.requireNonNull(witBundleSource, "witBundleSource must not be null");

        final SignedJWT signedJwt = parseToken(token);
        final WitSvid witSvid = toWitSvid(signedJwt);

        final WitBundle witBundle = witBundleSource.getBundleForTrustDomain(witSvid.spiffeId.getTrustDomain());
        final PublicKey witAuthority = witBundle.findWitAuthority(signedJwt.getHeader().getKeyID());
        verifySignature(signedJwt, witAuthority);
        return witSvid;
    }

    /**
     * Parses and validates a WIT-SVID without verifying its signature.
     * <p>
     * Use it only for a token that comes from a trusted source, such as the Workload API. Anyone can create a token
     * that this method accepts.
     *
     * @param token a WIT-SVID in JWS compact serialization
     * @return an instance of a {@link WitSvid}
     * @throws WitSvidException if the token is malformed or expired, breaks a rule of the WIT-SVID specification, or
     *                          uses an unsupported algorithm
     */
    public static WitSvid parseInsecure(String token) throws WitSvidException {
        Objects.requireNonNull(token, "token must not be null");
        return toWitSvid(parseToken(token));
    }

    /**
     * Returns the SPIFFE ID of the workload, from the 'sub' claim.
     *
     * @return the SPIFFE ID of the workload
     */
    public SpiffeId getSpiffeId() {
        return spiffeId;
    }

    /**
     * Returns the expiration time, from the 'exp' claim.
     *
     * @return the expiration time
     */
    public Instant getExpiry() {
        return expiry;
    }

    /**
     * Returns the public key of the workload, from the 'cnf' claim. It verifies the proof that comes with the token,
     * not the signature of the token itself.
     *
     * @return the public key of the workload
     */
    public PublicKey getPublicKey() {
        return publicKey;
    }

    /**
     * Returns all the claims of the token.
     *
     * @return an unmodifiable map of claims
     */
    public Map<String, Object> getClaims() {
        return Collections.unmodifiableMap(claims);
    }

    /**
     * Returns the token that this WIT-SVID was parsed from.
     *
     * @return the token in JWS compact serialization
     */
    public String getToken() {
        return token;
    }

    // The 'alg' of the key in the 'cnf' claim. The proof that comes with the token must be signed with it.
    JWSAlgorithm getPublicKeyAlgorithm() {
        return publicKeyAlgorithm;
    }

    private static SignedJWT parseToken(final String token) throws WitSvidException {
        try {
            return SignedJWT.parse(token);
        } catch (ParseException | RuntimeException e) {
            throw new WitSvidException("Unable to parse WIT-SVID token", e);
        }
    }

    private static WitSvid toWitSvid(final SignedJWT signedJwt) throws WitSvidException {
        validateHeader(signedJwt.getHeader());

        final JWTClaimsSet claimsSet = parseClaims(signedJwt);
        if (claimsSet.getClaims().containsKey("aud")) {
            throw new WitSvidException("Token must not have an audience claim");
        }
        final SpiffeId spiffeId = parseSubject(claimsSet.getSubject());
        final JWK confirmationKey = parseConfirmationKey(claimsSet.getClaim("cnf"));
        final PublicKey publicKey = toPublicKey(confirmationKey);
        final JWSAlgorithm publicKeyAlgorithm = parseKeyAlgorithm(confirmationKey);
        final Instant expiry = parseExpiration(claimsSet.getExpirationTime());
        validateNotBefore(claimsSet.getNotBeforeTime());

        return new WitSvid(
                spiffeId, expiry, publicKey, publicKeyAlgorithm, claimsSet.getClaims(), signedJwt.serialize());
    }

    private static void validateHeader(final JWSHeader header) throws WitSvidException {
        if (header.getType() == null || !HEADER_TYP_WIT.equals(header.getType().getType())) {
            throw new WitSvidException(
                    String.format("Token header 'typ' must be '%s', got '%s'", HEADER_TYP_WIT, header.getType()));
        }
        if (StringUtils.isBlank(header.getKeyID())) {
            throw new WitSvidException("Token header missing key id");
        }
        if (!isSupportedAlgorithm(header.getAlgorithm())) {
            throw new WitSvidException(
                    "Token header has a missing or unsupported 'alg': " + header.getAlgorithm());
        }
    }

    // A WIT is a JWT, so it shares the list of algorithms with JwtSvid. The WIT-SVID specification also allows ML-DSA,
    // which this library does not support yet.
    private static boolean isSupportedAlgorithm(final Algorithm algorithm) {
        if (algorithm == null) {
            return false;
        }
        try {
            JwtSignatureAlgorithm.parse(algorithm.getName());
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static JWTClaimsSet parseClaims(final SignedJWT signedJwt) throws WitSvidException {
        try {
            return signedJwt.getJWTClaimsSet();
        } catch (ParseException | RuntimeException e) {
            throw new WitSvidException("Unable to parse the claims of the WIT-SVID token", e);
        }
    }

    private static SpiffeId parseSubject(final String subject) throws WitSvidException {
        if (StringUtils.isBlank(subject)) {
            throw new WitSvidException("Token missing subject claim");
        }
        try {
            return SpiffeId.parse(subject);
        } catch (InvalidSpiffeIdException e) {
            throw new WitSvidException(String.format("Subject %s cannot be parsed as a SPIFFE ID", subject), e);
        }
    }

    private static JWK parseConfirmationKey(final Object cnf) throws WitSvidException {
        final Object jwkObject = cnf instanceof Map ? ((Map<?, ?>) cnf).get("jwk") : null;
        if (!(jwkObject instanceof Map)) {
            throw new WitSvidException("Token missing 'cnf' claim with a 'jwk' object");
        }

        final JWK jwk;
        try {
            @SuppressWarnings("unchecked") final Map<String, Object> jsonObject = (Map<String, Object>) jwkObject;
            jwk = JWK.parse(jsonObject);
        } catch (ParseException | RuntimeException e) {
            throw new WitSvidException("Unable to parse 'cnf.jwk'", e);
        }
        if (jwk.isPrivate()) {
            throw new WitSvidException("'cnf.jwk' must not contain a private key");
        }
        if (!isSupportedAlgorithm(jwk.getAlgorithm())) {
            throw new WitSvidException("'cnf.jwk' has a missing or unsupported 'alg': " + jwk.getAlgorithm());
        }
        return jwk;
    }

    private static JWSAlgorithm parseKeyAlgorithm(final JWK jwk) throws WitSvidException {
        final JWSAlgorithm algorithm = JWSAlgorithm.parse(jwk.getAlgorithm().getName());
        if (!isAlgorithmValidForConfirmationKey(algorithm, jwk)) {
            throw new WitSvidException("'cnf.jwk' has an 'alg' that does not match its key: " + algorithm);
        }
        return algorithm;
    }

    // Each ECDSA algorithm works with a single curve. Every RSA algorithm works with any RSA key.
    private static boolean isAlgorithmValidForConfirmationKey(final JWSAlgorithm algorithm, final JWK jwk) {
        if (jwk instanceof ECKey) {
            final Set<Curve> curves = Curve.forJWSAlgorithm(algorithm);
            return curves != null && curves.contains(jwk.toECKey().getCurve());
        }
        return JWSAlgorithm.Family.RSA.contains(algorithm);
    }

    private static PublicKey toPublicKey(final JWK jwk) throws WitSvidException {
        try {
            if (jwk instanceof ECKey) {
                return jwk.toECKey().toECPublicKey();
            }
            if (jwk instanceof RSAKey) {
                return jwk.toRSAKey().toRSAPublicKey();
            }
        } catch (JOSEException | RuntimeException e) {
            throw new WitSvidException("Unable to convert 'cnf.jwk' to a public key", e);
        }
        throw new WitSvidException(String.format("'cnf.jwk' has an unsupported key type: %s", jwk.getKeyType()));
    }

    private static Instant parseExpiration(final Date expirationTime) throws WitSvidException {
        if (expirationTime == null) {
            throw new WitSvidException("Token missing expiration claim");
        }
        final Instant expiry = expirationTime.toInstant();
        if (!expiry.isAfter(Instant.now())) {
            throw new WitSvidException("Token has expired");
        }
        return expiry;
    }

    private static void validateNotBefore(final Date notBefore) throws WitSvidException {
        final Instant latestAccepted = Instant.now().plus(NOT_BEFORE_LEEWAY);
        if (notBefore != null && notBefore.toInstant().isAfter(latestAccepted)) {
            throw new WitSvidException("Token is not yet valid");
        }
    }

    private static void verifySignature(final SignedJWT signedJwt, final PublicKey witAuthority)
            throws WitSvidException {
        final String keyId = signedJwt.getHeader().getKeyID();
        final boolean verified;
        try {
            verified = signedJwt.verify(newVerifier(witAuthority));
        } catch (JOSEException e) {
            throw new WitSvidException(
                    String.format("Error verifying signature with the authority with keyId=%s", keyId), e);
        }
        if (!verified) {
            throw new WitSvidException(
                    String.format("Signature invalid: cannot be verified with the authority with keyId=%s", keyId));
        }
    }

    // The verifier rejects a token whose 'alg' does not match the type of the key.
    static JWSVerifier newVerifier(final PublicKey publicKey) throws JOSEException {
        if (publicKey instanceof ECPublicKey) {
            return new ECDSAVerifier((ECPublicKey) publicKey);
        }
        if (publicKey instanceof RSAPublicKey) {
            return new RSASSAVerifier((RSAPublicKey) publicKey);
        }
        throw new JOSEException("Unsupported key type: " + publicKey.getAlgorithm());
    }
}
