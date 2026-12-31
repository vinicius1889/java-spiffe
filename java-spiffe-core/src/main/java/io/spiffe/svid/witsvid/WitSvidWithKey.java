package io.spiffe.svid.witsvid;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import io.spiffe.exception.WitSvidException;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.text.ParseException;
import java.util.Objects;

/**
 * Represents a WIT-SVID of this workload, together with its private key.
 * <p>
 * The private key signs the proofs that this workload sends with the token. It must never leave the workload. A token
 * received from another workload has no private key, so it is a plain {@link WitSvid}.
 */
public final class WitSvidWithKey {

    private final WitSvid witSvid;
    private final PrivateKey privateKey;
    private final String hint;

    private WitSvidWithKey(WitSvid witSvid, PrivateKey privateKey, String hint) {
        this.witSvid = witSvid;
        this.privateKey = privateKey;
        this.hint = hint;
    }

    /**
     * Parses a WIT-SVID and its private key, and checks that they belong together. It does not verify the signature of
     * the token.
     * <p>
     * Use it only for a token that comes from a trusted source, such as the Workload API.
     *
     * @param token         a WIT-SVID in JWS compact serialization
     * @param privateKeyJwk the private key of the workload, as a JWK
     * @param hint          tells the workload how to use this WIT-SVID when it has more than one, or an empty string
     * @return an instance of a {@link WitSvidWithKey}
     * @throws WitSvidException if the token is not valid, if the private key cannot be parsed, or if it does not match
     *                          the public key in the token
     */
    public static WitSvidWithKey parseInsecure(String token, String privateKeyJwk, String hint)
            throws WitSvidException {
        Objects.requireNonNull(token, "token must not be null");
        Objects.requireNonNull(privateKeyJwk, "privateKeyJwk must not be null");
        Objects.requireNonNull(hint, "hint must not be null");

        final WitSvid witSvid = WitSvid.parseInsecure(token);
        final PrivateKey privateKey = parsePrivateKey(privateKeyJwk);
        validateKeysMatch(privateKey, witSvid.getPublicKey());
        return new WitSvidWithKey(witSvid, privateKey, hint);
    }

    /**
     * Returns the WIT-SVID, without the private key.
     *
     * @return the WIT-SVID
     */
    public WitSvid getWitSvid() {
        return witSvid;
    }

    /**
     * Returns the private key of the workload. It matches {@link WitSvid#getPublicKey()}.
     *
     * @return the private key of the workload
     */
    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    /**
     * Returns the hint, which tells the workload how to use this WIT-SVID when it has more than one.
     *
     * @return the hint, or an empty string if there is none
     */
    public String getHint() {
        return hint;
    }

    // The parser errors are left out of the exceptions, because their messages could contain parts of the private key.
    private static PrivateKey parsePrivateKey(final String privateKeyJwk) throws WitSvidException {
        final JWK jwk;
        try {
            jwk = JWK.parse(privateKeyJwk);
        } catch (ParseException | RuntimeException e) {
            throw new WitSvidException("Unable to parse the private key of the WIT-SVID");
        }
        if (!jwk.isPrivate()) {
            throw new WitSvidException("The JWK of the WIT-SVID does not contain a private key");
        }

        try {
            if (jwk instanceof ECKey) {
                return jwk.toECKey().toECPrivateKey();
            }
            if (jwk instanceof RSAKey) {
                return jwk.toRSAKey().toRSAPrivateKey();
            }
        } catch (JOSEException | RuntimeException e) {
            throw new WitSvidException("Unable to convert the private key of the WIT-SVID");
        }
        throw new WitSvidException(
                String.format("The private key of the WIT-SVID has an unsupported key type: %s", jwk.getKeyType()));
    }

    // Signs with the private key and verifies with the public key. Comparing the public parts of the two JWKs would not
    // detect a wrong private part.
    private static void validateKeysMatch(final PrivateKey privateKey, final PublicKey publicKey)
            throws WitSvidException {
        final byte[] data = "WIT-SVID key check".getBytes(StandardCharsets.UTF_8);
        boolean match;
        try {
            final String algorithm = "RSA".equals(privateKey.getAlgorithm()) ? "SHA256withRSA" : "SHA256withECDSA";
            final Signature signature = Signature.getInstance(algorithm);
            signature.initSign(privateKey);
            signature.update(data);
            final byte[] signed = signature.sign();

            signature.initVerify(publicKey);
            signature.update(data);
            match = signature.verify(signed);
        } catch (GeneralSecurityException | RuntimeException e) {
            // Keys of different types or curves can also fail here.
            match = false;
        }
        if (!match) {
            throw new WitSvidException("The private key does not match the public key in the WIT-SVID");
        }
    }
}
