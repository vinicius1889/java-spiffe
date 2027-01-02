package io.spiffe.svid.witsvid;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.WitSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.utils.TestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class WitSvidTest {

    private static final TrustDomain TRUST_DOMAIN = TrustDomain.parse("example.org");
    private static final String SPIFFE_ID = "spiffe://example.org/myservice";
    private static final String KEY_ID = "authority";
    private static final JOSEObjectType WIT = new JOSEObjectType("wit+jwt");

    private static final KeyPair P256 = TestUtils.generateECKeyPair(Curve.P_256);
    private static final KeyPair P384 = TestUtils.generateECKeyPair(Curve.P_384);
    private static final KeyPair P521 = TestUtils.generateECKeyPair(Curve.P_521);
    private static final KeyPair RSA = TestUtils.generateRSAKeyPair(2048);

    // The key of the workload, inside the token. It is not the key that signs the token.
    private static final KeyPair WORKLOAD = TestUtils.generateECKeyPair(Curve.P_256);

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
    void validatesTokenSignedWithEachSupportedAlgorithm(String name) throws Exception {
        JWSAlgorithm algorithm = JWSAlgorithm.parse(name);
        KeyPair authority = keyPairFor(algorithm);
        Map<String, Object> claims = validClaims();
        String token = sign(header(algorithm), claims, authority);

        WitSvid svid = WitSvid.parseAndValidate(token, bundle(authority.getPublic()));

        assertEquals(SpiffeId.parse(SPIFFE_ID), svid.getSpiffeId());
        assertEquals(WORKLOAD.getPublic(), svid.getPublicKey());
        assertEquals(claims.get("exp"), svid.getExpiry().getEpochSecond());
        assertEquals(claims.get("cnf"), svid.getClaims().get("cnf"));
        assertEquals(token, svid.getToken());
    }

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
    void acceptsAWorkloadKeyOfEachSupportedAlgorithm(String name) throws Exception {
        JWSAlgorithm algorithm = JWSAlgorithm.parse(name);
        PublicKey workloadKey = keyPairFor(algorithm).getPublic();

        WitSvid svid = WitSvid.parseInsecure(token(withJwk(jwk(workloadKey, name))));

        assertEquals(workloadKey, svid.getPublicKey());
        assertEquals(algorithm, svid.getPublicKeyAlgorithm());
    }

    static Stream<Arguments> algorithmsOfOtherKeys() {
        return Stream.of(
                Arguments.of(P256, "ES384"),
                Arguments.of(P256, "RS256"),
                Arguments.of(P384, "ES256"),
                Arguments.of(P521, "PS512"),
                Arguments.of(RSA, "ES256"));
    }

    @ParameterizedTest
    @MethodSource("algorithmsOfOtherKeys")
    void rejectsAWorkloadKeyWithTheAlgorithmOfAnotherKey(KeyPair workloadKey, String algorithm) {
        assertRejected(token(withJwk(jwk(workloadKey.getPublic(), algorithm))),
                "'cnf.jwk' has an 'alg' that does not match its key: " + algorithm);
    }

    @Test
    void rejectsUnsupportedKeyTypes() throws Exception {
        Map<String, Object> jwk = new HashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed25519");
        jwk.put("x", Base64URL.encode(new byte[32]).toString());
        jwk.put("alg", "ES256");

        assertRejected(token(withJwk(jwk)), "'cnf.jwk' has an unsupported key type: OKP");

        PublicKey dsaKey = KeyPairGenerator.getInstance("DSA").generateKeyPair().getPublic();
        assertInvalidSignature("Error verifying signature", token(validClaims()), dsaKey);
    }

    @Test
    void optionalAndUnknownClaimsAreKept() throws Exception {
        Map<String, Object> claims = with("jti", "id");
        claims.put("iss", "https://issuer.example.org");
        claims.put("other", "value");

        WitSvid svid = WitSvid.parseInsecure(token(claims));

        assertEquals("id", svid.getClaims().get("jti"));
        assertEquals("value", svid.getClaims().get("other"));
    }

    static Stream<Arguments> invalidClaims() {
        long now = now();
        return Stream.of(
                Arguments.of(with("aud", "audience"), "Token must not have an audience claim"),
                Arguments.of(with("aud", Collections.emptyList()), "Token must not have an audience claim"),
                Arguments.of(with("aud", 5), "Unable to parse the claims of the WIT-SVID token"),
                Arguments.of(without("sub"), "Token missing subject claim"),
                Arguments.of(with("sub", " "), "Token missing subject claim"),
                Arguments.of(with("sub", "myservice"), "Subject myservice cannot be parsed as a SPIFFE ID"),
                Arguments.of(with("sub", 5), "Subject 5 cannot be parsed as a SPIFFE ID"),
                Arguments.of(without("exp"), "Token missing expiration claim"),
                Arguments.of(with("exp", now - 1), "Token has expired"),
                Arguments.of(with("exp", "tomorrow"), "Unable to parse the claims of the WIT-SVID token"),
                Arguments.of(with("nbf", now + 300), "Token is not yet valid"),
                Arguments.of(without("cnf"), "Token missing 'cnf' claim with a 'jwk' object"),
                Arguments.of(with("cnf", "key"), "Token missing 'cnf' claim with a 'jwk' object"),
                Arguments.of(with("cnf", Collections.singletonMap("kid", "key")),
                        "Token missing 'cnf' claim with a 'jwk' object"),
                Arguments.of(withJwk(Collections.emptyMap()), "Unable to parse 'cnf.jwk'"),
                Arguments.of(withJwk(workloadJwk("x", "AQ")), "Unable to parse 'cnf.jwk'"),
                Arguments.of(withJwk(workloadJwk("alg", null)), "'cnf.jwk' has a missing or unsupported 'alg': null"),
                Arguments.of(withJwk(workloadJwk("alg", "none")), "'cnf.jwk' has a missing or unsupported 'alg': none"),
                Arguments.of(withJwk(workloadJwk("alg", "HS256")),
                        "'cnf.jwk' has a missing or unsupported 'alg': HS256"),
                Arguments.of(withJwk(privateWorkloadJwk()), "'cnf.jwk' must not contain a private key"));
    }

    @ParameterizedTest
    @MethodSource("invalidClaims")
    void rejectsInvalidClaims(Map<String, Object> claims, String message) {
        assertRejected(token(claims), message);
    }

    static Stream<Arguments> invalidHeaders() {
        return Stream.of(
                Arguments.of(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(KEY_ID),
                        "Token header 'typ' must be 'wit+jwt', got 'null'"),
                Arguments.of(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(KEY_ID).type(JOSEObjectType.JWT),
                        "Token header 'typ' must be 'wit+jwt', got 'JWT'"),
                Arguments.of(new JWSHeader.Builder(JWSAlgorithm.ES256).type(WIT), "Token header missing key id"),
                Arguments.of(new JWSHeader.Builder(JWSAlgorithm.ES256).type(WIT).keyID(" "),
                        "Token header missing key id"));
    }

    @ParameterizedTest
    @MethodSource("invalidHeaders")
    void rejectsInvalidHeader(JWSHeader.Builder header, String message) {
        assertRejected(sign(header.build(), validClaims(), P256), message);
    }

    @Test
    void rejectsUnsupportedAlgorithms() throws Exception {
        JWSObject hmacToken = new JWSObject(header(JWSAlgorithm.HS256), new Payload(validClaims()));
        hmacToken.sign(new MACSigner(new byte[32]));

        assertRejected(hmacToken.serialize(), "Token header has a missing or unsupported 'alg': HS256");
        assertRejected(withHeader("{\"alg\":\"ML-DSA-44\",\"typ\":\"wit+jwt\",\"kid\":\"authority\"}"),
                "Token header has a missing or unsupported 'alg': ML-DSA-44");
        assertRejected(withHeader("{\"alg\":\"none\",\"typ\":\"wit+jwt\",\"kid\":\"authority\"}"),
                "Unable to parse WIT-SVID token");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "token", "a.b.c", "..", "e30.e30.e30", "bnVsbA.bnVsbA.bnVsbA"})
    void rejectsMalformedToken(String token) {
        assertRejected(token, "Unable to parse WIT-SVID token");
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "text", "{\"sub\":"})
    void rejectsPayloadThatIsNotAnObject(String payload) {
        String[] parts = token(validClaims()).split("\\.");
        assertRejected(parts[0] + "." + Base64URL.encode(payload) + "." + parts[2],
                "Unable to parse the claims of the WIT-SVID token");
    }

    @Test
    void rejectsNullAudience() {
        String[] parts = token(validClaims()).split("\\.");
        String payload = new Payload(validClaims()).toString().replaceFirst("\\{", "{\"aud\":null,");
        assertRejected(parts[0] + "." + Base64URL.encode(payload) + "." + parts[2],
                "Token must not have an audience claim");
    }

    @Test
    void notBeforeAllowsClockSkew() throws Exception {
        WitSvid.parseInsecure(token(with("nbf", now() + 30)));
    }

    @Test
    void onlyParseAndValidateChecksTheSignature() throws Exception {
        String[] parts = token(validClaims()).split("\\.");
        String payload = Base64URL.encode(new Payload(with("sub", "spiffe://example.org/admin")).toString()).toString();
        String tampered = parts[0] + "." + payload + "." + parts[2];

        assertEquals("/admin", WitSvid.parseInsecure(tampered).getSpiffeId().getPath());
        assertInvalidSignature("Signature invalid", tampered, P256.getPublic());
    }

    @Test
    void rejectsTokenSignedByAnotherKey() {
        assertInvalidSignature("Signature invalid", token(validClaims()), WORKLOAD.getPublic());
        assertInvalidSignature("Error verifying signature", token(validClaims()), P384.getPublic());
        assertInvalidSignature("Error verifying signature", token(validClaims()), RSA.getPublic());
    }

    private static void assertInvalidSignature(String message, String token, PublicKey authority) {
        WitSvidException e = assertThrows(WitSvidException.class,
                () -> WitSvid.parseAndValidate(token, bundle(authority)));
        assertEquals(message, e.getMessage().substring(0, message.length()));
    }

    @Test
    void rejectsUnknownAuthorityAndTrustDomain() {
        String token = token(validClaims());
        String foreignToken = token(with("sub", "spiffe://other.org/myservice"));
        WitBundle emptyBundle = new WitBundle(TRUST_DOMAIN, Collections.emptyMap());

        assertThrows(AuthorityNotFoundException.class, () -> WitSvid.parseAndValidate(token, emptyBundle));
        assertThrows(BundleNotFoundException.class,
                () -> WitSvid.parseAndValidate(foreignToken, bundle(P256.getPublic())));
    }

    @Test
    void cannotBeModifiedThroughItsGetters() throws Exception {
        WitSvid svid = WitSvid.parseInsecure(token(validClaims()));
        Instant expiry = svid.getExpiry();

        ((Date) svid.getClaims().get("exp")).setTime(0);

        assertEquals(expiry, svid.getExpiry());
        assertThrows(UnsupportedOperationException.class, () -> svid.getClaims().clear());
    }

    @Test
    void spacesAroundTheTokenAreRemoved() throws Exception {
        String token = token(validClaims());

        assertEquals(token, WitSvid.parseInsecure(" " + token + "\n").getToken());
    }

    @Test
    void nullArgumentsAreRejected() {
        assertThrows(NullPointerException.class, () -> WitSvid.parseInsecure(null));
        assertThrows(NullPointerException.class,
                () -> WitSvid.parseAndValidate(null, bundle(P256.getPublic())));
        assertThrows(NullPointerException.class, () -> WitSvid.parseAndValidate("token", null));
    }

    private static void assertRejected(String token, String message) {
        assertEquals(message,
                assertThrows(WitSvidException.class, () -> WitSvid.parseInsecure(token)).getMessage());
        assertEquals(message, assertThrows(WitSvidException.class,
                () -> WitSvid.parseAndValidate(token, bundle(P256.getPublic()))).getMessage());
    }

    private static WitBundle bundle(PublicKey authority) {
        return new WitBundle(TRUST_DOMAIN, Collections.singletonMap(KEY_ID, authority));
    }

    private static long now() {
        return Instant.now().getEpochSecond();
    }

    private static Map<String, Object> validClaims() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", SPIFFE_ID);
        claims.put("exp", now() + 3600);
        claims.put("cnf", Collections.singletonMap("jwk", workloadJwk("alg", "ES256")));
        return claims;
    }

    private static Map<String, Object> with(String claim, Object value) {
        Map<String, Object> claims = validClaims();
        claims.put(claim, value);
        return claims;
    }

    private static Map<String, Object> without(String claim) {
        Map<String, Object> claims = validClaims();
        claims.remove(claim);
        return claims;
    }

    private static Map<String, Object> withJwk(Map<String, Object> jwk) {
        return with("cnf", Collections.singletonMap("jwk", jwk));
    }

    private static Map<String, Object> jwk(PublicKey key, String algorithm) {
        JWSAlgorithm alg = JWSAlgorithm.parse(algorithm);
        if (key instanceof RSAPublicKey) {
            return new RSAKey.Builder((RSAPublicKey) key).algorithm(alg).build().toJSONObject();
        }
        ECPublicKey ecKey = (ECPublicKey) key;
        return new ECKey.Builder(Curve.forECParameterSpec(ecKey.getParams()), ecKey)
                .algorithm(alg).build().toJSONObject();
    }

    // The public key of the workload with one member changed, or removed if the value is null.
    private static Map<String, Object> workloadJwk(String member, String value) {
        Map<String, Object> jwk = new ECKey.Builder(Curve.P_256, (ECPublicKey) WORKLOAD.getPublic())
                .algorithm(JWSAlgorithm.ES256).build().toJSONObject();
        if (value == null) {
            jwk.remove(member);
        } else {
            jwk.put(member, value);
        }
        return jwk;
    }

    private static Map<String, Object> privateWorkloadJwk() {
        return new ECKey.Builder(Curve.P_256, (ECPublicKey) WORKLOAD.getPublic())
                .privateKey((ECPrivateKey) WORKLOAD.getPrivate())
                .algorithm(JWSAlgorithm.ES256).build().toJSONObject();
    }

    private static KeyPair keyPairFor(JWSAlgorithm algorithm) {
        if (JWSAlgorithm.ES256.equals(algorithm)) return P256;
        if (JWSAlgorithm.ES384.equals(algorithm)) return P384;
        if (JWSAlgorithm.ES512.equals(algorithm)) return P521;
        return RSA;
    }

    private static JWSHeader header(JWSAlgorithm algorithm) {
        return new JWSHeader.Builder(algorithm).type(WIT).keyID(KEY_ID).build();
    }

    private static String withHeader(String header) {
        String[] parts = token(validClaims()).split("\\.");
        return Base64URL.encode(header) + "." + parts[1] + "." + parts[2];
    }

    private static String token(Map<String, Object> claims) {
        return sign(header(JWSAlgorithm.ES256), claims, P256);
    }

    private static String sign(JWSHeader header, Map<String, Object> claims, KeyPair authority) {
        try {
            JWSSigner signer = authority == RSA
                    ? new RSASSASigner(authority.getPrivate())
                    : new ECDSASigner((ECPrivateKey) authority.getPrivate());
            JWSObject jws = new JWSObject(header, new Payload(claims));
            jws.sign(signer);
            return jws.serialize();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
