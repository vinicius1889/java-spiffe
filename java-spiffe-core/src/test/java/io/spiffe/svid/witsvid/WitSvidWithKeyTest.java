package io.spiffe.svid.witsvid;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.exception.WitSvidException;
import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Collections;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class WitSvidWithKeyTest {

    private static final String SPIFFE_ID = "spiffe://example.org/myservice";
    private static final String KEYS_DO_NOT_MATCH = "The private key does not match the public key in the WIT-SVID";

    private static ECKey authority;
    private static ECKey p256;
    private static ECKey otherP256;
    private static ECKey p384;
    private static ECKey p521;
    private static RSAKey rsa;
    private static RSAKey otherRsa;

    @BeforeAll
    static void createKeys() throws Exception {
        authority = new ECKeyGenerator(Curve.P_256).keyID("authority").generate();
        p256 = new ECKeyGenerator(Curve.P_256).algorithm(JWSAlgorithm.ES256).generate();
        otherP256 = new ECKeyGenerator(Curve.P_256).algorithm(JWSAlgorithm.ES256).generate();
        p384 = new ECKeyGenerator(Curve.P_384).algorithm(JWSAlgorithm.ES384).generate();
        p521 = new ECKeyGenerator(Curve.P_521).algorithm(JWSAlgorithm.ES512).generate();
        rsa = new RSAKeyGenerator(2048).algorithm(JWSAlgorithm.RS256).generate();
        otherRsa = new RSAKeyGenerator(2048).algorithm(JWSAlgorithm.RS256).generate();
    }

    @Test
    void parsesAnEcKeyOfEachSupportedCurve() throws Exception {
        for (ECKey key : new ECKey[]{p256, p384, p521}) {
            String token = token(key);

            WitSvidWithKey svid = WitSvidWithKey.parseInsecure(token, key.toJSONString(), "internal");

            assertEquals(SpiffeId.parse(SPIFFE_ID), svid.getWitSvid().getSpiffeId());
            assertEquals(token, svid.getWitSvid().getToken());
            assertEquals(key.toECPrivateKey(), svid.getPrivateKey());
            assertEquals("internal", svid.getHint());
        }
    }

    @Test
    void parsesAnRsaKeyWithoutHint() throws Exception {
        WitSvidWithKey svid = WitSvidWithKey.parseInsecure(token(rsa), rsa.toJSONString(), "");

        assertEquals(rsa.toRSAPrivateKey(), svid.getPrivateKey());
        assertEquals("", svid.getHint());
    }

    @Test
    void rejectsAKeyFromADifferentPair() throws Exception {
        assertRejected(token(p256), otherP256.toJSONString(), KEYS_DO_NOT_MATCH);
        assertRejected(token(p256), p384.toJSONString(), KEYS_DO_NOT_MATCH);
        assertRejected(token(p256), rsa.toJSONString(), KEYS_DO_NOT_MATCH);
        assertRejected(token(rsa), otherRsa.toJSONString(), KEYS_DO_NOT_MATCH);
        assertRejected(token(rsa), p256.toJSONString(), KEYS_DO_NOT_MATCH);
    }

    // The public part of the JWK is the one in the token, so comparing only the public parts would accept this key.
    @Test
    void rejectsAWrongPrivatePartWithTheRightPublicPart() throws Exception {
        ECKey key = new ECKey.Builder(p256).d(otherP256.getD()).build();

        assertRejected(token(p256), key.toJSONString(), KEYS_DO_NOT_MATCH);
    }

    @Test
    void rejectsAJwkWithoutPrivateKey() throws Exception {
        assertRejected(token(p256), p256.toPublicJWK().toJSONString(),
                "The JWK of the WIT-SVID does not contain a private key");
    }

    @Test
    void rejectsAnUnsupportedKeyType() throws Exception {
        JWK symmetricKey = new OctetSequenceKey.Builder(new byte[32]).build();

        assertRejected(token(p256), symmetricKey.toJSONString(),
                "The private key of the WIT-SVID has an unsupported key type: oct");
    }

    @Test
    void rejectsAMalformedKeyWithoutRevealingIt() throws Exception {
        String truncated = "{\"kty\":\"EC\",\"d\":\"c2VjcmV0\"";
        String incomplete = "{\"kty\":\"EC\",\"d\":\"c2VjcmV0\"}";

        for (String key : new String[]{"", "not json", truncated, incomplete}) {
            WitSvidException e = assertRejected(token(p256), key, "Unable to parse the private key of the WIT-SVID");
            assertNull(e.getCause());
            assertFalse(e.getMessage().contains("c2VjcmV0"));
        }
    }

    @Test
    void rejectsAnInvalidToken() throws Exception {
        assertRejected(token(p256, Instant.now().minusSeconds(60)), p256.toJSONString(), "Token has expired");
    }

    @Test
    void rejectsNullArguments() throws Exception {
        String token = token(p256);
        String key = p256.toJSONString();

        assertThrows(NullPointerException.class, () -> WitSvidWithKey.parseInsecure(null, key, ""));
        assertThrows(NullPointerException.class, () -> WitSvidWithKey.parseInsecure(token, null, ""));
        assertThrows(NullPointerException.class, () -> WitSvidWithKey.parseInsecure(token, key, null));
    }

    private static WitSvidException assertRejected(String token, String privateKey, String message) {
        WitSvidException e = assertThrows(WitSvidException.class,
                () -> WitSvidWithKey.parseInsecure(token, privateKey, ""));
        assertEquals(message, e.getMessage());
        return e;
    }

    private static String token(JWK workloadKey) throws Exception {
        return token(workloadKey, Instant.now().plusSeconds(300));
    }

    private static String token(JWK workloadKey, Instant expiry) throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("wit+jwt")).keyID(authority.getKeyID()).build(),
                new JWTClaimsSet.Builder()
                        .subject(SPIFFE_ID)
                        .expirationTime(Date.from(expiry))
                        .claim("cnf", Collections.singletonMap("jwk", workloadKey.toPublicJWK().toJSONObject()))
                        .build());
        jwt.sign(new ECDSASigner(authority));
        return jwt.serialize();
    }
}
