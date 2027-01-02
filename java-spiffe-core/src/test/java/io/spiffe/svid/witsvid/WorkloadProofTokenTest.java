package io.spiffe.svid.witsvid;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.WitSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class WorkloadProofTokenTest {

    private static final String AUDIENCE = "https://billing.example.org/pay";

    // The WIT of the example in the WPT draft, and its 'wth'.
    private static final String DRAFT_WIT = "eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ."
            + "eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkRFNBIiwiY3J2IjoiRWQyNTUxOSIsImt0eSI6Ik9LUCIsIngiOiIxQ1hYdmZsTl9MVlZz"
            + "SXNZWHNVdkIwM0ptbEdXZUNIcVFWdW91Q0Y5MmJnIn19LCJleHAiOjE3NDU1MTI1MTAsImlhdCI6MTc0NTUwODkxMCwianRpIjoi"
            + "eC1fMUNUTDJjY2EzQ1NFNGN3Yl9sIiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zcGVjaWZpYy13b3JrbG9hZCJ9."
            + "ohKJ50QaW8ydALJwaA0Sz4ys3hcN_1S-aTZBytMGc3u8QWUmn5uxUDSonoZFAfZk1Ro1kR4vE_xa7mvoE37R-Q";
    private static final String DRAFT_WTH = "X9wiPgq3jlSGzAegHCGhNO1lJgUbDoI1Mjkat5QHJB0";

    private static ECKey authority;
    private static ECKey p256;
    private static ECKey p384;
    private static ECKey p521;
    private static RSAKey rsa;

    @BeforeAll
    static void createKeys() throws Exception {
        authority = new ECKeyGenerator(Curve.P_256).keyID("authority").generate();
        p256 = new ECKeyGenerator(Curve.P_256).generate();
        p384 = new ECKeyGenerator(Curve.P_384).generate();
        p521 = new ECKeyGenerator(Curve.P_521).generate();
        rsa = new RSAKeyGenerator(2048).generate();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
    void signsTheProofWithTheKeyAndAlgorithmOfTheWitSvid(String algorithm) throws Exception {
        WitSvidWithKey svid = witSvid(algorithm);

        SignedJWT proof = SignedJWT.parse(WorkloadProofToken.create(svid, AUDIENCE));

        assertEquals(JWSAlgorithm.parse(algorithm), proof.getHeader().getAlgorithm());
        assertEquals("wpt+jwt", proof.getHeader().getType().getType());
        assertTrue(proof.verify(verifier(keyFor(algorithm))));
    }

    @Test
    void containsTheClaimsOfTheDraft() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

        String proof = WorkloadProofToken.create(svid, AUDIENCE, Duration.ofMinutes(2), clockAt(now));
        JWTClaimsSet claims = SignedJWT.parse(proof).getJWTClaimsSet();

        assertEquals(new HashSet<>(Arrays.asList("aud", "exp", "jti", "wth")), claims.getClaims().keySet());
        assertEquals(Collections.singletonList(AUDIENCE), claims.getAudience());
        assertEquals(now.plusSeconds(120), claims.getExpirationTime().toInstant());
        assertEquals(16, new Base64URL(claims.getJWTID()).decode().length);
        assertEquals(WorkloadProofToken.hash(svid.getWitSvid().getToken()), claims.getStringClaim("wth"));
    }

    @Test
    void expiresAfter60SecondsByDefault() throws Exception {
        Instant before = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String proof = WorkloadProofToken.create(witSvid("ES256"), AUDIENCE);
        Instant after = Instant.now();

        Instant expiry = SignedJWT.parse(proof).getJWTClaimsSet().getExpirationTime().toInstant();

        assertFalse(expiry.isBefore(before.plusSeconds(60)));
        assertFalse(expiry.isAfter(after.plusSeconds(60)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"PT1S", "PT5M"})
    void acceptsTheShortestAndTheLongestLifetime(String lifetime) throws Exception {
        WorkloadProofToken.create(witSvid("ES256"), AUDIENCE, Duration.parse(lifetime));
    }

    @ParameterizedTest
    @ValueSource(strings = {"PT-1M", "PT0S", "PT0.999S", "PT5M0.001S", "PT1H"})
    void rejectsALifetimeOutsideTheLimits(String lifetime) throws Exception {
        WitSvidWithKey svid = witSvid("ES256");

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> WorkloadProofToken.create(svid, AUDIENCE, Duration.parse(lifetime)));

        assertEquals("lifetime must be between 1 second and 5 minutes, got " + lifetime, e.getMessage());
    }

    // The draft and go-spiffe use a string. A list with one item is also valid in a JWT, but go-spiffe rejects it.
    @Test
    void writesTheAudienceAsAString() throws Exception {
        SignedJWT proof = SignedJWT.parse(WorkloadProofToken.create(witSvid("ES256"), AUDIENCE));

        assertEquals(AUDIENCE, proof.getPayload().toJSONObject().get("aud"));
    }

    @Test
    void hashMatchesTheExampleOfTheDraft() {
        assertEquals(DRAFT_WTH, WorkloadProofToken.hash(DRAFT_WIT));
    }

    @Test
    void eachProofHasItsOwnId() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");

        String first = SignedJWT.parse(WorkloadProofToken.create(svid, AUDIENCE)).getJWTClaimsSet().getJWTID();
        String second = SignedJWT.parse(WorkloadProofToken.create(svid, AUDIENCE)).getJWTClaimsSet().getJWTID();

        assertNotEquals(first, second);
    }

    @Test
    void rejectsAnExpiredWitSvid() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        Instant expiry = svid.getWitSvid().getExpiry();

        WorkloadProofToken.create(svid, AUDIENCE, Duration.ofSeconds(60), clockAt(expiry.minusSeconds(1)));
        WitSvidException e = assertThrows(WitSvidException.class,
                () -> WorkloadProofToken.create(svid, AUDIENCE, Duration.ofSeconds(60), clockAt(expiry)));

        assertEquals("Cannot create a proof for a WIT-SVID that has expired", e.getMessage());
    }

    @Test
    void rejectsMissingArguments() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");

        assertThrows(NullPointerException.class, () -> WorkloadProofToken.create(null, AUDIENCE));
        assertThrows(NullPointerException.class, () -> WorkloadProofToken.create(svid, null));
        assertThrows(NullPointerException.class, () -> WorkloadProofToken.create(svid, AUDIENCE, null));
        assertThrows(IllegalArgumentException.class, () -> WorkloadProofToken.create(svid, ""));
        assertThrows(IllegalArgumentException.class, () -> WorkloadProofToken.create(svid, " "));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"})
    void verifiesTheProofsThatItCreates(String algorithm) throws Exception {
        WitSvidWithKey svid = witSvid(algorithm);
        String wit = svid.getWitSvid().getToken();

        WitSvid sender = WorkloadProofToken.verify(wit, WorkloadProofToken.create(svid, AUDIENCE), AUDIENCE, bundle());

        assertEquals(SpiffeId.parse("spiffe://example.org/myservice"), sender.getSpiffeId());
        assertEquals(wit, sender.getToken());
    }

    @Test
    void rejectsAStolenWitWithAProofSignedByAnotherKey() throws Exception {
        String wit = witSvid("ES256").getWitSvid().getToken();
        ECKey attackerKey = new ECKeyGenerator(Curve.P_256).generate();

        assertRejected(wit, sign(proofHeader("ES256"), proofClaims(wit), new ECDSASigner(attackerKey)),
                "Proof signature invalid: it was not signed with the key of the WIT-SVID");
    }

    @Test
    void rejectsAProofWithAModifiedClaim() throws Exception {
        String wit = witSvid("ES256").getWitSvid().getToken();
        Map<String, Object> modified = proofClaims(wit);
        modified.put("aud", "https://other.example.org/pay");
        String[] parts = proof(modified).split("\\.");
        String payload = Base64URL.encode(new Payload(proofClaims(wit)).toString()).toString();

        assertRejected(wit, parts[0] + "." + payload + "." + parts[2],
                "Proof signature invalid: it was not signed with the key of the WIT-SVID");
    }

    // Both WITs have the same key, so only 'wth' tells them apart.
    @Test
    void rejectsAProofOfAnotherWitWithTheSameKey() throws Exception {
        String wit = wit("ES256", Instant.now().plusSeconds(300));
        String otherWit = wit("ES256", Instant.now().plusSeconds(600));

        assertRejected(wit, proof(proofClaims(otherWit)), "Proof claim 'wth' does not match the WIT-SVID");
    }

    // The same RSA key can create both signatures, so the signature is valid and only the 'alg' is wrong.
    @Test
    void rejectsAnotherAlgorithmOfTheSameKey() throws Exception {
        String wit = wit("PS256", Instant.now().plusSeconds(300));

        assertRejected(wit, sign(proofHeader("RS256"), proofClaims(wit), new RSASSASigner(rsa)),
                "Proof header 'alg' must be 'PS256', as in the WIT-SVID, got 'RS256'");
    }

    @Test
    void rejectsASymmetricAlgorithm() throws Exception {
        String wit = wit("RS256", Instant.now().plusSeconds(300));

        assertRejected(wit, sign(proofHeader("HS256"), proofClaims(wit), new MACSigner(rsa.toPublicKey().getEncoded())),
                "Proof header 'alg' must be 'RS256', as in the WIT-SVID, got 'HS256'");
    }

    @Test
    void rejectsAnotherTypeOfToken() throws Exception {
        String wit = witSvid("ES256").getWitSvid().getToken();
        JWSHeader jwt = new JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType.JWT).build();
        JWSHeader noType = new JWSHeader.Builder(JWSAlgorithm.ES256).build();

        assertRejected(wit, sign(jwt, proofClaims(wit), new ECDSASigner(p256)),
                "Proof header 'typ' must be 'wpt+jwt', got 'JWT'");
        assertRejected(wit, sign(noType, proofClaims(wit), new ECDSASigner(p256)),
                "Proof header 'typ' must be 'wpt+jwt', got 'null'");
        assertRejected(wit, wit, "Proof header 'typ' must be 'wpt+jwt', got 'wit+jwt'");
    }

    static Stream<Arguments> invalidProofClaims() {
        long now = Instant.now().getEpochSecond();
        String wrongAudience = "Proof audience must be '" + AUDIENCE + "', got ";
        return Stream.of(
                Arguments.of("wth", null, "Proof claim 'wth' does not match the WIT-SVID"),
                Arguments.of("wth", DRAFT_WTH, "Proof claim 'wth' does not match the WIT-SVID"),
                Arguments.of("wth", 5, "Proof claim 'wth' does not match the WIT-SVID"),
                Arguments.of("aud", null, wrongAudience + "[]"),
                Arguments.of("aud", "https://other.example.org/pay", wrongAudience + "[https://other.example.org/pay]"),
                Arguments.of("aud", "https://billing.example.org", wrongAudience + "[https://billing.example.org]"),
                Arguments.of("aud", Arrays.asList(AUDIENCE, "other"), wrongAudience + "[" + AUDIENCE + ", other]"),
                Arguments.of("exp", null, "Proof missing expiration claim"),
                Arguments.of("exp", "tomorrow", "Unable to parse the claims of the proof"),
                Arguments.of("exp", now - 60, "Proof has expired"),
                Arguments.of("exp", now + 3600, "Proof expires too far in the future"),
                Arguments.of("nbf", now + 60, "Proof is not yet valid"),
                Arguments.of("jti", null, "Proof missing 'jti' claim"),
                Arguments.of("jti", " ", "Proof missing 'jti' claim"),
                Arguments.of("tth", "hash", "Proof claim 'tth' is not supported"),
                Arguments.of("oth", Collections.emptyMap(), "Proof claim 'oth' is not supported"));
    }

    @ParameterizedTest
    @MethodSource("invalidProofClaims")
    void rejectsInvalidProofClaims(String claim, Object value, String message) throws Exception {
        String wit = witSvid("ES256").getWitSvid().getToken();
        Map<String, Object> claims = proofClaims(wit);
        if (value == null) {
            claims.remove(claim);
        } else {
            claims.put(claim, value);
        }

        assertRejected(wit, proof(claims), message);
    }

    @Test
    void ignoresUnknownClaims() throws Exception {
        String wit = witSvid("ES256").getWitSvid().getToken();
        Map<String, Object> claims = proofClaims(wit);
        claims.put("example.com/other", "value");

        WorkloadProofToken.verify(wit, proof(claims), AUDIENCE, bundle());
    }

    @Test
    void allowsTenSecondsOfDifferenceBetweenClocks() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        String wit = svid.getWitSvid().getToken();
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant expiry = now.plus(Duration.ofMinutes(5));
        String proof = WorkloadProofToken.create(svid, AUDIENCE, Duration.ofMinutes(5), clockAt(now));

        verifyAt(expiry.plusSeconds(10), wit, proof);
        assertRejectedAt(expiry.plusSeconds(11), wit, proof, "Proof has expired");

        verifyAt(now.minusSeconds(10), wit, proof);
        assertRejectedAt(now.minusSeconds(11), wit, proof, "Proof expires too far in the future");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "token", "a.b.c", "..", "e30.e30.e30"})
    void rejectsAMalformedProof(String proof) throws Exception {
        assertRejected(witSvid("ES256").getWitSvid().getToken(), proof, "Unable to parse the proof");
    }

    @Test
    void rejectsAWitThatTheBundlesCannotValidate() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        String wit = svid.getWitSvid().getToken();
        String proof = WorkloadProofToken.create(svid, AUDIENCE);
        TrustDomain trustDomain = TrustDomain.parse("example.org");
        WitBundle wrongKey = new WitBundle(trustDomain, Collections.singletonMap("authority", p256.toPublicKey()));
        WitBundle empty = new WitBundle(trustDomain, Collections.emptyMap());
        WitBundle otherDomain = new WitBundle(TrustDomain.parse("other.org"), Collections.emptyMap());

        assertThrows(WitSvidException.class, () -> WorkloadProofToken.verify(wit, proof, AUDIENCE, wrongKey));
        assertThrows(AuthorityNotFoundException.class, () -> WorkloadProofToken.verify(wit, proof, AUDIENCE, empty));
        assertThrows(BundleNotFoundException.class,
                () -> WorkloadProofToken.verify(wit, proof, AUDIENCE, otherDomain));
    }

    @Test
    void rejectsARepeatedProofOnlyWithACache() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        String wit = svid.getWitSvid().getToken();
        String proof = WorkloadProofToken.create(svid, AUDIENCE);
        String otherProof = WorkloadProofToken.create(svid, AUDIENCE);
        ProofReplayCache cache = newReplayCache();

        WorkloadProofToken.verify(wit, proof, AUDIENCE, bundle());
        WorkloadProofToken.verify(wit, proof, AUDIENCE, bundle());

        WorkloadProofToken.verify(wit, proof, AUDIENCE, bundle(), cache);
        WitSvidException e = assertThrows(WitSvidException.class,
                () -> WorkloadProofToken.verify(wit, proof, AUDIENCE, bundle(), cache));
        assertEquals("Proof was already used", e.getMessage());
        WorkloadProofToken.verify(wit, otherProof, AUDIENCE, bundle(), cache);
    }

    @Test
    void recordsTheProofForAsLongAsItIsAccepted() throws Exception {
        String wit = witSvid("ES256").getWitSvid().getToken();
        Map<String, Object> claims = proofClaims(wit);
        ProofReplayCache cache = mock(ProofReplayCache.class);
        when(cache.addIfNew(any(), any(), any())).thenReturn(true);

        WorkloadProofToken.verify(wit, proof(claims), AUDIENCE, bundle(), cache);

        verify(cache).addIfNew(SpiffeId.parse("spiffe://example.org/myservice"), "id",
                Instant.ofEpochSecond((long) claims.get("exp") + 10));
    }

    @Test
    void doesNotRecordAnInvalidProof() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        String proof = WorkloadProofToken.create(svid, "https://other.example.org/pay");
        ProofReplayCache cache = mock(ProofReplayCache.class);

        assertThrows(WitSvidException.class, () -> WorkloadProofToken.verify(
                svid.getWitSvid().getToken(), proof, AUDIENCE, bundle(), cache));

        verifyNoInteractions(cache);
    }

    @Test
    void doesNotAcceptAProofIfTheCacheFails() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        String proof = WorkloadProofToken.create(svid, AUDIENCE);
        ProofReplayCache cache = (sender, proofId, expiry) -> {
            throw new IllegalStateException("storage is down");
        };

        assertThrows(IllegalStateException.class, () -> WorkloadProofToken.verify(
                svid.getWitSvid().getToken(), proof, AUDIENCE, bundle(), cache));
    }

    @Test
    void verifyRejectsMissingArguments() throws Exception {
        WitSvidWithKey svid = witSvid("ES256");
        String wit = svid.getWitSvid().getToken();
        String proof = WorkloadProofToken.create(svid, AUDIENCE);

        assertThrows(NullPointerException.class, () -> WorkloadProofToken.verify(null, proof, AUDIENCE, bundle()));
        assertThrows(NullPointerException.class, () -> WorkloadProofToken.verify(wit, null, AUDIENCE, bundle()));
        assertThrows(NullPointerException.class, () -> WorkloadProofToken.verify(wit, proof, null, bundle()));
        assertThrows(NullPointerException.class, () -> WorkloadProofToken.verify(wit, proof, AUDIENCE, null));
        assertThrows(NullPointerException.class,
                () -> WorkloadProofToken.verify(wit, proof, AUDIENCE, bundle(), null));
        assertThrows(IllegalArgumentException.class, () -> WorkloadProofToken.verify(wit, proof, " ", bundle()));
    }

    private static void assertRejected(String wit, String proof, String message) {
        assertRejectedAt(Instant.now(), wit, proof, message);
    }

    private static void assertRejectedAt(Instant now, String wit, String proof, String message) {
        WitSvidException e = assertThrows(WitSvidException.class,
                () -> verifyAt(now, wit, proof));
        assertEquals(message, e.getMessage());
    }

    private static WitSvid verifyAt(Instant now, String wit, String proof) throws Exception {
        return WorkloadProofToken.verify(wit, proof, AUDIENCE, bundle(), newReplayCache(), clockAt(now));
    }

    // Enough for a test, but not for an application: it never removes the expired proofs.
    private static ProofReplayCache newReplayCache() {
        Set<String> used = new HashSet<>();
        return (sender, proofId, expiry) -> used.add(sender + " " + proofId);
    }

    private static WitBundle bundle() throws Exception {
        return new WitBundle(TrustDomain.parse("example.org"),
                Collections.singletonMap(authority.getKeyID(), authority.toPublicKey()));
    }

    private static Map<String, Object> proofClaims(String wit) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("aud", AUDIENCE);
        claims.put("exp", Instant.now().getEpochSecond() + 60);
        claims.put("jti", "id");
        claims.put("wth", WorkloadProofToken.hash(wit));
        return claims;
    }

    private static JWSHeader proofHeader(String algorithm) {
        return new JWSHeader.Builder(JWSAlgorithm.parse(algorithm)).type(new JOSEObjectType("wpt+jwt")).build();
    }

    private static String proof(Map<String, Object> claims) throws Exception {
        return sign(proofHeader("ES256"), claims, new ECDSASigner(p256));
    }

    private static String sign(JWSHeader header, Map<String, Object> claims, JWSSigner signer) throws Exception {
        JWSObject jws = new JWSObject(header, new Payload(claims));
        jws.sign(signer);
        return jws.serialize();
    }

    private static Clock clockAt(Instant instant) {
        return Clock.fixed(instant, ZoneOffset.UTC);
    }

    private static JWK keyFor(String algorithm) {
        switch (algorithm) {
            case "ES256":
                return p256;
            case "ES384":
                return p384;
            case "ES512":
                return p521;
            default:
                return rsa;
        }
    }

    private static JWSVerifier verifier(JWK key) throws Exception {
        return key instanceof ECKey ? new ECDSAVerifier(key.toECKey()) : new RSASSAVerifier(key.toRSAKey());
    }

    private static WitSvidWithKey witSvid(String algorithm) throws Exception {
        String wit = wit(algorithm, Instant.now().plusSeconds(300));
        return WitSvidWithKey.parseInsecure(wit, keyFor(algorithm).toJSONString(), "");
    }

    private static String wit(String algorithm, Instant expiry) throws Exception {
        Map<String, Object> jwk = keyFor(algorithm).toPublicJWK().toJSONObject();
        jwk.put("alg", algorithm);

        SignedJWT wit = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("wit+jwt")).keyID(authority.getKeyID()).build(),
                new JWTClaimsSet.Builder()
                        .subject("spiffe://example.org/myservice")
                        .expirationTime(Date.from(expiry))
                        .claim("cnf", Collections.singletonMap("jwk", jwk))
                        .build());
        wit.sign(new ECDSASigner(authority));
        return wit.serialize();
    }
}
