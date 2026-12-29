package io.spiffe.bundle.witbundle;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.WitBundleException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.utils.TestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECFieldFp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WitBundleTest {

    private static final TrustDomain TRUST_DOMAIN = TrustDomain.parse("example.org");
    private static final KeyUse WIT_SVID = new KeyUse("wit-svid");

    private static final ECPublicKey EC_KEY =
            (ECPublicKey) TestUtils.generateECKeyPair(Curve.P_384).getPublic();
    private static final RSAPublicKey RSA_KEY = (RSAPublicKey) TestUtils.generateRSAKeyPair(2048).getPublic();

    @Test
    void parsesEcAndRsaKeys() throws Exception {
        WitBundle bundle = parse(ecJwk("ec", WIT_SVID), rsaJwk("rsa", WIT_SVID));

        assertEquals(TRUST_DOMAIN, bundle.getTrustDomain());
        assertEquals(2, bundle.getWitAuthorities().size());
        assertEquals(EC_KEY, bundle.findWitAuthority("ec"));
        assertEquals(RSA_KEY, bundle.findWitAuthority("rsa"));
    }

    @Test
    void keyWithoutUseIsOnlyAcceptedFromTheWorkloadApi() throws Exception {
        String unmarked = rsaJwk("rsa", null);

        assertEquals(Collections.singletonMap("ec", EC_KEY),
                parse(unmarked, ecJwk("ec", WIT_SVID)).getWitAuthorities());
        assertEquals(RSA_KEY, parseFromWorkloadApi(unmarked).findWitAuthority("rsa"));
    }

    @Test
    void lastKeyIsKeptAndLoggedWhenDifferentKeysHaveTheSameKeyId() throws Exception {
        String[] keys = {ecJwk("shared", WIT_SVID), rsaJwk("shared", WIT_SVID)};
        Map<String, PublicKey> lastKey = Collections.singletonMap("shared", RSA_KEY);

        List<String> messages = captureLog(() -> {
            assertEquals(lastKey, parse(keys).getWitAuthorities());
            assertEquals(lastKey, parseFromWorkloadApi(keys).getWitAuthorities());
        });

        String message = "Found 1 repeated \"kid\" in the WIT bundle of trust domain example.org; the last key was kept";
        assertEquals(Arrays.asList(message, message), messages);
    }

    @Test
    void sameKeyTwiceIsNotLogged() throws Exception {
        String key = ecJwk("ec", WIT_SVID);

        List<String> messages = captureLog(() ->
                assertEquals(Collections.singletonMap("ec", EC_KEY), parse(key, key).getWitAuthorities()));

        assertTrue(messages.isEmpty());
    }

    private interface Action {
        void run() throws Exception;
    }

    private static List<String> captureLog(Action action) throws Exception {
        List<String> messages = new ArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                messages.add(record.getMessage());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger(WitBundle.class.getName());
        logger.addHandler(handler);
        try {
            action.run();
        } finally {
            logger.removeHandler(handler);
        }
        return messages;
    }

    @Test
    void documentWithoutWitAuthoritiesIsRejected() {
        assertNoWitAuthorities("0 of 0");
        assertNoWitAuthorities("1 of 1", ecJwk("ec", null));
        assertNoWitAuthorities("1 of 2", ecJwk("ec", null), rsaJwk("rsa", new KeyUse("jwt-svid")));
        assertNoWitAuthorities("0 of 1", "{\"kty\":\"EC\",\"use\":\"wit-svid\",\"kid\":\"bad\"}");
    }

    private static void assertNoWitAuthorities(String unmarked, String... keys) {
        WitBundleException e = assertThrows(WitBundleException.class, () -> parse(keys));
        assertEquals("No WIT authorities found for trust domain example.org: " + unmarked + " key(s) have no \"use\"",
                e.getMessage());
    }

    // Rejecting the update would leave the removed keys trusted.
    @Test
    void workloadApiBundleWithoutKeysHasNoAuthorities() throws Exception {
        assertTrue(parseFromWorkloadApi().getWitAuthorities().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"jwt-svid\"", "\"x509-svid\"", "\"sig\"", "\"WIT-SVID\"", "\"\"", "1"})
    void keyForOtherUseIsNotTrusted(String use) throws Exception {
        String other = rsaJwk("shared", null).replaceFirst("\\{", "{\"use\":" + use + ",");

        assertThrows(WitBundleException.class, () -> parse(other));
        assertTrue(parseFromWorkloadApi(other).getWitAuthorities().isEmpty());
        // It doesn't replace the WIT authority that has the same key ID either.
        assertEquals(EC_KEY, parse(ecJwk("shared", WIT_SVID), other).findWitAuthority("shared"));
    }

    @ParameterizedTest
    @MethodSource("unusableKeys")
    void unusableKeyIsSkippedAndTheOthersAreKept(String unusableKey) throws Exception {
        // These keys have no "use", which parse() would ignore them for.
        assertTrue(parseFromWorkloadApi(unusableKey).getWitAuthorities().isEmpty());
        assertEquals(Collections.singletonMap("ec", EC_KEY),
                parseFromWorkloadApi(unusableKey, ecJwk("ec", WIT_SVID)).getWitAuthorities());
    }

    static Stream<String> unusableKeys() {
        ECKey ec = new ECKey.Builder(Curve.P_384, EC_KEY).build();
        BigInteger p = ((ECFieldFp) EC_KEY.getParams().getCurve().getField()).getP();
        Base64URL xPlusP = Base64URL.encode(ec.getX().decodeToBigInteger().add(p));
        return Stream.of(
                "{}",
                "{\"kid\":\"bad\"}",
                "{\"kty\":\"unknown\",\"kid\":\"bad\"}",
                "{\"kty\":\"oct\",\"kid\":\"bad\",\"k\":\"c2VjcmV0\"}",
                "{\"kty\":\"OKP\",\"kid\":\"bad\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}",
                "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-999\",\"x\":\"AQ\",\"y\":\"AQ\"}",
                "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-384\",\"x\":\"" + ec.getX() + "\"}",
                "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-384\",\"x\":\"AQ\",\"y\":\"AQ\"}",
                "{\"kty\":\"EC\",\"kid\":\"bad\",\"crv\":\"P-384\",\"x\":\"" + xPlusP + "\",\"y\":\"" + ec.getY() + "\"}",
                "{\"kty\":\"RSA\",\"kid\":\"bad\",\"e\":\"AQAB\"}",
                "{\"kty\":\"RSA\",\"kid\":\"bad\",\"n\":\"AQAB\",\"e\":\"AQAB\"}");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "null", "[]", "not json", "{}", "{\"keys\":null}", "{\"keys\":{}}",
            "{\"keys\":[1]}", "{\"keys\":[null]}", "{\"keys\":["})
    void malformedDocumentIsRejected(String document) {
        WitBundleException e = assertThrows(WitBundleException.class,
                () -> WitBundle.parse(TRUST_DOMAIN, bytes(document)));
        assertEquals("Could not parse bundle from bytes", e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "\"kid\":null,", "\"kid\":\"\",", "\"kid\":\" \",", "\"kid\":1,"})
    void keyWithoutKeyIdIsSkippedAndTheOthersAreKept(String keyId) throws Exception {
        String key = rsaJwk(null, WIT_SVID).replaceFirst("\\{", "{" + keyId);
        Map<String, PublicKey> others = Collections.singletonMap("ec", EC_KEY);

        assertEquals(others, parse(key, ecJwk("ec", WIT_SVID)).getWitAuthorities());
        assertEquals(others, parseFromWorkloadApi(key, ecJwk("ec", WIT_SVID)).getWitAuthorities());
        assertThrows(WitBundleException.class, () -> parse(key));
        assertTrue(parseFromWorkloadApi(key).getWitAuthorities().isEmpty());
    }

    @Test
    void bundleDoesNotShareItsAuthorities() {
        Map<String, PublicKey> authorities = new HashMap<>();
        WitBundle bundle = new WitBundle(TRUST_DOMAIN, authorities);

        authorities.put("key", EC_KEY);

        assertThrows(AuthorityNotFoundException.class, () -> bundle.findWitAuthority("key"));
        assertThrows(UnsupportedOperationException.class, () -> bundle.getWitAuthorities().put("key", EC_KEY));
    }

    @Test
    void onlyItsOwnTrustDomainIsFound() throws Exception {
        WitBundle bundle = new WitBundle(TRUST_DOMAIN, Collections.emptyMap());

        assertSame(bundle, bundle.getBundleForTrustDomain(TRUST_DOMAIN));
        assertThrows(BundleNotFoundException.class,
                () -> bundle.getBundleForTrustDomain(TrustDomain.parse("other.org")));
    }

    @Test
    void equalityUsesTrustDomainAndAuthorities() {
        Map<String, PublicKey> authorities = Collections.singletonMap("key", EC_KEY);
        WitBundle bundle = new WitBundle(TRUST_DOMAIN, authorities);

        assertEquals(bundle, new WitBundle(TRUST_DOMAIN, authorities));
        assertEquals(bundle.hashCode(), new WitBundle(TRUST_DOMAIN, authorities).hashCode());
        assertNotEquals(bundle, new WitBundle(TRUST_DOMAIN, Collections.emptyMap()));
        assertNotEquals(bundle, new WitBundle(TrustDomain.parse("other.org"), authorities));
    }

    private static WitBundle parse(String... keys) throws WitBundleException {
        return WitBundle.parse(TRUST_DOMAIN, bytes(jwks(keys)));
    }

    private static WitBundle parseFromWorkloadApi(String... keys) throws WitBundleException {
        return WitBundle.parseWorkloadApiBundle(TRUST_DOMAIN, bytes(jwks(keys)));
    }

    private static String jwks(String... keys) {
        return "{\"keys\":[" + String.join(",", keys) + "]}";
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String ecJwk(String keyId, KeyUse use) {
        return new ECKey.Builder(Curve.P_384, EC_KEY).keyID(keyId).keyUse(use).build().toJSONString();
    }

    private static String rsaJwk(String keyId, KeyUse use) {
        return new RSAKey.Builder(RSA_KEY).keyID(keyId).keyUse(use).build().toJSONString();
    }
}
