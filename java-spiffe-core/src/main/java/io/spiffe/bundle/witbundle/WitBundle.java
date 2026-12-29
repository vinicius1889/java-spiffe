package io.spiffe.bundle.witbundle;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import io.spiffe.bundle.BundleSource;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.WitBundleException;
import io.spiffe.spiffeid.TrustDomain;
import org.apache.commons.lang3.StringUtils;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Represents a collection of trusted WIT authorities (Public Keys) for a trust domain.
 * They must only be used to validate WIT-SVIDs.
 */
public final class WitBundle implements BundleSource<WitBundle> {

    private static final Logger log = Logger.getLogger(WitBundle.class.getName());

    private static final KeyUse WIT_SVID_USE = new KeyUse("wit-svid");

    private final TrustDomain trustDomain;

    private final Map<String, PublicKey> witAuthorities;

    /**
     * Creates a new WIT bundle for a trust domain with WIT authorities (public keys associated to keyIds).
     *
     * @param trustDomain    a {@link TrustDomain} to associate to the WitBundle
     * @param witAuthorities a Map of public keys, keyed by key ID
     */
    public WitBundle(TrustDomain trustDomain, Map<String, PublicKey> witAuthorities) {
        this.trustDomain = Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        Objects.requireNonNull(witAuthorities, "witAuthorities must not be null");
        this.witAuthorities = new ConcurrentHashMap<>(witAuthorities);
    }

    /**
     * Parses the WIT authorities of a SPIFFE bundle, a standard RFC 7517 JWKS document that can also hold keys for
     * other types of SVID. The bytes are usually the contents of a file. For a bundle from the Workload API, use
     * {@link #parseWorkloadApiBundle(TrustDomain, byte[])}.
     * <p>
     * Key Types supported are EC and RSA. A key that can't be used is skipped and the others are kept: for example,
     * one with another key type, an unknown curve, a missing parameter or no key ID. The number of these keys is logged
     * as a warning.
     * <p>
     * A key whose {@code use} is not {@code wit-svid} belongs to another type of SVID, and is ignored. A key without
     * {@code use} is ignored too, and logged as a warning.
     * <p>
     * If different keys have the same key ID, the last one is kept and a warning is logged.
     *
     * @param trustDomain a {@link TrustDomain}
     * @param bundleBytes an array of bytes representing the SPIFFE bundle
     * @return an instance of a {@link WitBundle}
     * @throws WitBundleException if the bytes aren't a JWKS document, if no WIT authority is left, or if the Java
     *                            runtime fails to convert a key
     */
    public static WitBundle parse(TrustDomain trustDomain, byte[] bundleBytes) throws WitBundleException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        Objects.requireNonNull(bundleBytes, "bundleBytes must not be null");

        final List<Map<String, Object>> entries = parseJwkEntries(bundleBytes);
        final List<Map<String, Object>> markedEntries = removeMissingUseEntries(entries);
        final int removed = entries.size() - markedEntries.size();

        final WitBundle bundle = toWitBundle(trustDomain, removeWrongUseEntries(markedEntries));
        if (bundle.witAuthorities.isEmpty()) {
            throw new WitBundleException(String.format(
                    "No WIT authorities found for trust domain %s: %d of %d key(s) have no \"use\"",
                    trustDomain, removed, entries.size()));
        }
        if (removed > 0) {
            log.log(Level.WARNING, String.format(
                    "Ignored %d key(s) without \"use\" in the WIT bundle of trust domain %s", removed, trustDomain));
        }
        return bundle;
    }

    /**
     * Parses a WIT bundle that comes from a {@code FetchWITBundles} response of the Workload API.
     * <p>
     * It works like {@link #parse(TrustDomain, byte[])}, with two differences. It accepts keys without {@code use},
     * because SPIRE omits it there and that response only contains WIT authorities. If no key is left, it returns a
     * bundle without WIT authorities instead of failing, so that an update that removes the last key takes effect.
     * <p>
     * Don't use this method for bundles from any other source.
     *
     * @param trustDomain a {@link TrustDomain}
     * @param bundleBytes an array of bytes representing the WIT bundle
     * @return an instance of a {@link WitBundle}
     * @throws WitBundleException if the bytes aren't a JWKS document, or if the Java runtime fails to convert a key
     */
    public static WitBundle parseWorkloadApiBundle(TrustDomain trustDomain, byte[] bundleBytes)
            throws WitBundleException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        Objects.requireNonNull(bundleBytes, "bundleBytes must not be null");

        return toWitBundle(trustDomain, removeWrongUseEntries(parseJwkEntries(bundleBytes)));
    }

    /**
     * Returns this WIT bundle if it belongs to the given trust domain.
     *
     * @param trustDomain a {@link TrustDomain}
     * @return a {@link WitBundle} for the trust domain
     * @throws BundleNotFoundException if there is no bundle for the given trust domain
     */
    @Override
    public WitBundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        Objects.requireNonNull(trustDomain, "trustDomain must not be null");
        if (this.trustDomain.equals(trustDomain)) {
            return this;
        }
        throw new BundleNotFoundException(String.format("No WIT bundle found for trust domain %s", trustDomain));
    }

    /**
     * Returns the trust domain of the bundle.
     *
     * @return the trust domain of the bundle
     */
    public TrustDomain getTrustDomain() {
        return trustDomain;
    }

    /**
     * Returns the WIT authorities in the bundle, keyed by key ID.
     *
     * @return an unmodifiable view of the WIT authorities in the bundle, keyed by key ID
     */
    public Map<String, PublicKey> getWitAuthorities() {
        return Collections.unmodifiableMap(witAuthorities);
    }

    /**
     * Finds the WIT authority with the given key ID in the bundle.
     *
     * @param keyId the key ID
     * @return the {@link PublicKey} associated to the key ID
     * @throws AuthorityNotFoundException if no authority is associated to the key ID
     */
    public PublicKey findWitAuthority(String keyId) throws AuthorityNotFoundException {
        Objects.requireNonNull(keyId, "keyId must not be null");
        PublicKey key = witAuthorities.get(keyId);
        if (key != null) {
            return key;
        }
        throw new AuthorityNotFoundException(
                String.format("No authority found for the trust domain %s and key id %s", trustDomain, keyId));
    }

    // Returns the unchecked entries of a JWK Set, because JWKSet.parse fails for the whole set when it can't parse one
    // of them.
    private static List<Map<String, Object>> parseJwkEntries(final byte[] bundleBytes) throws WitBundleException {
        try {
            // The JSON value null is parsed to a null map.
            final Map<String, Object> jwkSet =
                    JSONObjectUtils.parse(new String(bundleBytes, StandardCharsets.UTF_8));
            final List<Object> keys = jwkSet == null ? null : JSONObjectUtils.getJSONArray(jwkSet, "keys");
            if (keys == null) {
                throw new ParseException("Missing required \"keys\" member", 0);
            }

            final List<Map<String, Object>> entries = new ArrayList<>();
            for (Object key : keys) {
                if (!(key instanceof Map)) {
                    throw new ParseException("The \"keys\" JSON array must contain JSON objects only", 0);
                }
                @SuppressWarnings("unchecked") final Map<String, Object> jsonObject = (Map<String, Object>) key;
                entries.add(jsonObject);
            }
            return entries;
        } catch (ParseException e) {
            throw new WitBundleException("Could not parse bundle from bytes", e);
        }
    }

    // A document from outside the Workload API can hold keys for several types of SVID. Without "use", nothing says
    // which type a key is for, and the SPIFFE bundle specification requires it to be ignored.
    private static List<Map<String, Object>> removeMissingUseEntries(final List<Map<String, Object>> entries) {
        final List<Map<String, Object>> markedEntries = new ArrayList<>();
        for (Map<String, Object> entry : entries) {
            if (!isUseMissing(entry)) {
                markedEntries.add(entry);
            }
        }
        return markedEntries;
    }

    // if it has a "use", then it should be WIT. Otherwise it is ok to not be present
    private static List<Map<String, Object>> removeWrongUseEntries(final List<Map<String, Object>> entries) {
        final List<Map<String, Object>> remainingEntries = new ArrayList<>();
        for (Map<String, Object> entry : entries) {
            if (isUseMissing(entry) || hasWitUseDefined(entry)) {
                remainingEntries.add(entry);
            }
        }
        return remainingEntries;
    }

    private static WitBundle toWitBundle(final TrustDomain trustDomain, final List<Map<String, Object>> entries)
            throws WitBundleException {
        final Map<String, PublicKey> authorities = new HashMap<>();
        int skipped = 0;
        int repeated = 0;
        for (Map<String, Object> entry : entries) {
            final JWK jwk = parseUsableJwk(entry);
            if (jwk == null || StringUtils.isBlank(jwk.getKeyID())) {
                skipped++;
                continue;
            }
            final PublicKey publicKey = toPublicKey(jwk);
            if (publicKey == null) {
                skipped++;
                continue;
            }
            final PublicKey previousKey = authorities.put(jwk.getKeyID(), publicKey);
            if (previousKey != null && !previousKey.equals(publicKey)) {
                repeated++;
            }
        }

        if (skipped > 0) {
            // The key IDs are left out: they are arbitrary strings from the document.
            log.log(Level.WARNING, String.format(
                    "Skipped %d key(s) that are unusable or have no \"kid\" in the WIT bundle of trust domain %s",
                    skipped, trustDomain));
        }
        if (repeated > 0) {
            log.log(Level.WARNING, String.format(
                    "Found %d repeated \"kid\" in the WIT bundle of trust domain %s; the last key was kept",
                    repeated, trustDomain));
        }
        return new WitBundle(trustDomain, authorities);
    }

    private static boolean isUseMissing(final Map<String, Object> jsonObject) {
        return jsonObject.get("use") == null;
    }

    private static boolean hasWitUseDefined(final Map<String, Object> jsonObject) {
        return WIT_SVID_USE.getValue().equals(jsonObject.get("use"));
    }

    // Returns null if the key is unusable.
    private static JWK parseUsableJwk(final Map<String, Object> jsonObject) {
        try {
            final JWK jwk = JWK.parse(jsonObject);
            if (jwk instanceof ECKey) {
                return hasValidCoordinates(jwk.toECKey()) ? jwk : null;
            }
            return jwk instanceof RSAKey ? jwk : null;
        } catch (ParseException | RuntimeException e) {
            return null;
        }
    }

    // Nimbus has checked the curve equation, but modulo the field prime p, so it accepts x + p in place of x. A valid
    // point has both coordinates below p.
    private static boolean hasValidCoordinates(final ECKey ecKey) {
        final ECParameterSpec curve = ecKey.getCurve().toECParameterSpec();
        if (curve == null) {
            return false;
        }
        final BigInteger p = ((ECFieldFp) curve.getCurve().getField()).getP();
        return ecKey.getX().decodeToBigInteger().compareTo(p) < 0
                && ecKey.getY().decodeToBigInteger().compareTo(p) < 0;
    }

    // Returns null if the security provider rejects the key itself. Any other failure is a problem of the Java
    // runtime, such as a missing algorithm, and says nothing about the key.
    private static PublicKey toPublicKey(final JWK jwk) throws WitBundleException {
        try {
            return jwk instanceof ECKey ? jwk.toECKey().toECPublicKey() : jwk.toRSAKey().toRSAPublicKey();
        } catch (JOSEException | RuntimeException e) {
            if (e.getCause() instanceof InvalidKeySpecException) {
                return null;
            }
            throw new WitBundleException("Error adding authority of JWKS: could not convert the key", e);
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof WitBundle)) return false;
        WitBundle that = (WitBundle) o;
        return Objects.equals(trustDomain, that.trustDomain) &&
                Objects.equals(witAuthorities, that.witAuthorities);
    }

    @Override
    public int hashCode() {
        return Objects.hash(trustDomain, witAuthorities);
    }

    @Override
    public String toString() {
        return "WitBundle(" +
                "trustDomain=" + trustDomain +
                ", witAuthorities=" + witAuthorities +
                ')';
    }
}
