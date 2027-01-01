package io.spiffe.workloadapi;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.bundle.witbundle.WitBundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.WitSourceException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.witsvid.WitSvid;
import io.spiffe.svid.witsvid.WitSvidWithKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class DefaultWitSourceTest {

    private static final TrustDomain EXAMPLE_ORG = TrustDomain.parse("example.org");

    private static ECKey authority;
    private static WitSvidWithKey internal;
    private static WitSvidWithKey external;
    private static WitBundleSet bundles;

    private final WorkloadApiClient client = Mockito.mock(WorkloadApiClient.class);

    // The watchers that the source registers on the client. Calling them simulates an update from the agent.
    private Watcher<List<WitSvidWithKey>> svidWatcher;
    private Watcher<WitBundleSet> bundleWatcher;

    @BeforeAll
    static void createSvidsAndBundles() throws Exception {
        authority = new ECKeyGenerator(Curve.P_256).keyID("authority").generate();
        internal = svid("spiffe://example.org/myservice", "internal");
        external = svid("spiffe://example.org/partner-api", "external");
        bundles = bundlesWithKey("authority");
    }

    @BeforeEach
    void sendBothWhenTheSourceStarts() {
        whenSvidsAreWatched(watcher -> watcher.onUpdate(Arrays.asList(internal, external)));
        whenBundlesAreWatched(watcher -> watcher.onUpdate(bundles));
    }

    @Test
    void returnsTheFirstSvidAndTheBundles() throws Exception {
        WitSource source = newSource();

        assertSame(internal, source.getWitSvidWithKey());
        assertEquals(bundles.getBundleForTrustDomain(EXAMPLE_ORG), source.getBundleForTrustDomain(EXAMPLE_ORG));
    }

    @Test
    void validatesATokenOfAnotherWorkload() throws Exception {
        WitSource source = newSource();

        WitSvid caller = WitSvid.parseAndValidate(external.getWitSvid().getToken(), source);

        assertEquals("spiffe://example.org/partner-api", caller.getSpiffeId().toString());
    }

    @Test
    void failsForATrustDomainWithoutBundle() throws Exception {
        WitSource source = newSource();

        assertThrows(BundleNotFoundException.class,
                () -> source.getBundleForTrustDomain(TrustDomain.parse("partner.com")));
    }

    @Test
    void usesTheSvidChosenByThePicker() throws Exception {
        WitSource source = DefaultWitSource.newSource(options().svidPicker(svids -> svids.get(1)).build());

        assertSame(external, source.getWitSvidWithKey());
    }

    @Test
    void appliesLaterUpdates() throws Exception {
        WitSource source = newSource();

        svidWatcher.onUpdate(Collections.singletonList(external));
        bundleWatcher.onUpdate(bundlesWithKey("new-authority"));

        assertSame(external, source.getWitSvidWithKey());
        assertEquals(Collections.singleton("new-authority"),
                source.getBundleForTrustDomain(EXAMPLE_ORG).getWitAuthorities().keySet());
    }

    @Test
    void keepsTheCurrentValuesAfterAnError() throws Exception {
        WitSource source = newSource();

        svidWatcher.onError(new Exception("agent is down"));
        bundleWatcher.onError(new Exception("agent is down"));

        assertSame(internal, source.getWitSvidWithKey());
        assertEquals(bundles.getBundleForTrustDomain(EXAMPLE_ORG), source.getBundleForTrustDomain(EXAMPLE_ORG));
    }

    @Test
    void keepsTheCurrentSvidWhenThePickerRejectsAnUpdate() throws Exception {
        WitSource source = DefaultWitSource.newSource(options()
                .svidPicker(svids -> svids.contains(internal) ? internal : null)
                .build());

        svidWatcher.onUpdate(Collections.singletonList(external));

        assertSame(internal, source.getWitSvidWithKey());
    }

    @Test
    void creationFailsWhenThePickerReturnsNull() {
        WitSourceException e = assertThrows(WitSourceException.class,
                () -> DefaultWitSource.newSource(options().svidPicker(svids -> null).build()));

        assertEquals("The SVID picker returned null", rootCause(e).getMessage());
    }

    @Test
    void creationFailsWhenThePickerThrows() {
        RuntimeException pickerError = new RuntimeException("picker error");

        WitSourceException e = assertThrows(WitSourceException.class,
                () -> DefaultWitSource.newSource(options().svidPicker(svids -> {
                    throw pickerError;
                }).build()));

        assertSame(pickerError, rootCause(e));
    }

    @Test
    void creationFailsWhenTheSvidsFail() {
        Exception error = new Exception("no SVIDs");
        whenSvidsAreWatched(watcher -> watcher.onError(error));

        WitSourceException e = assertThrows(WitSourceException.class, this::newSource);

        assertEquals("Error creating WIT source", e.getMessage());
        assertSame(error, rootCause(e));
    }

    @Test
    void creationFailsWhenTheBundlesFail() {
        Exception error = new Exception("no bundles");
        whenBundlesAreWatched(watcher -> watcher.onError(error));

        WitSourceException e = assertThrows(WitSourceException.class, this::newSource);

        assertSame(error, rootCause(e));
    }

    @Test
    void creationTimesOutWhenTheSvidsDoNotArrive() {
        whenSvidsAreWatched(watcher -> { });

        assertCreationTimesOut();
    }

    @Test
    void creationTimesOutWhenTheBundlesDoNotArrive() {
        whenBundlesAreWatched(watcher -> { });

        assertCreationTimesOut();
    }

    @Test
    void creationFailsWhenTheThreadIsInterrupted() {
        whenBundlesAreWatched(watcher -> Thread.currentThread().interrupt());

        WitSourceException e = assertThrows(WitSourceException.class, this::newSource);

        // Thread.interrupted() also clears the status, so that it doesn't affect other tests.
        assertTrue(Thread.interrupted(), "the interrupt status was lost");
        assertInstanceOf(InterruptedException.class, e.getCause());
    }

    @Test
    void creationFailsWhenTheClientDoesNotSupportWit() {
        WorkloadApiClient otherClient = Mockito.mock(WorkloadApiClient.class, Mockito.CALLS_REAL_METHODS);

        WitSourceException e = assertThrows(WitSourceException.class,
                () -> DefaultWitSource.newSource(WitSourceOptions.builder().workloadApiClient(otherClient).build()));

        assertInstanceOf(UnsupportedOperationException.class, e.getCause());
    }

    @Test
    void creationFailsWhenTheAddressIsNotValid() {
        WitSourceOptions options = WitSourceOptions.builder().spiffeSocketPath("not an address").build();

        assertThrows(SocketEndpointAddressException.class, () -> DefaultWitSource.newSource(options));
    }

    @Test
    void creationRejectsNullOptions() {
        NullPointerException e = assertThrows(NullPointerException.class, () -> DefaultWitSource.newSource(null));

        assertEquals("options must not be null", e.getMessage());
    }

    @Test
    void aClosedSourceCannotBeUsed() throws Exception {
        WitSource source = newSource();

        source.close();
        source.close();

        assertThrows(IllegalStateException.class, source::getWitSvidWithKey);
        assertThrows(IllegalStateException.class, () -> source.getBundleForTrustDomain(EXAMPLE_ORG));
    }

    @Test
    void closeLeavesTheClientOfTheCallerOpen() throws Exception {
        newSource().close();

        verify(client, never()).close();
    }

    private WitSource newSource() throws Exception {
        return DefaultWitSource.newSource(options().build());
    }

    // The timeout only keeps a broken source from blocking the tests forever.
    private WitSourceOptions.Builder options() {
        return WitSourceOptions.builder().workloadApiClient(client).initTimeout(Duration.ofSeconds(5));
    }

    private void assertCreationTimesOut() {
        WitSourceException e = assertThrows(WitSourceException.class,
                () -> DefaultWitSource.newSource(options().initTimeout(Duration.ofMillis(1)).build()));

        assertInstanceOf(TimeoutException.class, e.getCause());
    }

    private void whenSvidsAreWatched(Consumer<Watcher<List<WitSvidWithKey>>> action) {
        doAnswer(invocation -> {
            svidWatcher = invocation.getArgument(0);
            action.accept(svidWatcher);
            return null;
        }).when(client).watchWitSvids(any());
    }

    private void whenBundlesAreWatched(Consumer<Watcher<WitBundleSet>> action) {
        doAnswer(invocation -> {
            bundleWatcher = invocation.getArgument(0);
            action.accept(bundleWatcher);
            return null;
        }).when(client).watchWitBundles(any());
    }

    private static Throwable rootCause(Throwable e) {
        return e.getCause() == null ? e : rootCause(e.getCause());
    }

    private static WitBundleSet bundlesWithKey(String keyId) throws Exception {
        return WitBundleSet.of(Collections.singletonList(
                new WitBundle(EXAMPLE_ORG, Collections.singletonMap(keyId, authority.toECPublicKey()))));
    }

    private static WitSvidWithKey svid(String spiffeId, String hint) throws Exception {
        ECKey workloadKey = new ECKeyGenerator(Curve.P_256).algorithm(JWSAlgorithm.ES256).generate();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType("wit+jwt")).keyID(authority.getKeyID()).build(),
                new JWTClaimsSet.Builder()
                        .subject(spiffeId)
                        .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                        .claim("cnf", Collections.singletonMap("jwk", workloadKey.toPublicJWK().toJSONObject()))
                        .build());
        jwt.sign(new ECDSASigner(authority));
        return WitSvidWithKey.parseInsecure(jwt.serialize(), workloadKey.toJSONString(), hint);
    }
}
