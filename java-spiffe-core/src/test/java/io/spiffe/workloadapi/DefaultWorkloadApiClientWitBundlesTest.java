package io.spiffe.workloadapi;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import io.spiffe.bundle.witbundle.WitBundleSet;
import io.spiffe.exception.WitBundleException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.workloadapi.grpc.SpiffeWorkloadAPIGrpc;
import io.spiffe.workloadapi.grpc.Workload;
import io.spiffe.workloadapi.internal.ManagedChannelWrapper;
import io.spiffe.workloadapi.internal.SecurityHeaderInterceptor;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.IOException;
import java.time.Duration;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultWorkloadApiClientWitBundlesTest {

    private static final TrustDomain EXAMPLE_ORG = TrustDomain.parse("example.org");
    private static final TrustDomain DOMAIN_TEST = TrustDomain.parse("domain.test");

    private static ECKey key1;
    private static ECKey key2;

    private final WitBundlesApi workloadApi = new WitBundlesApi();
    private final RecordingWatcher watcher = new RecordingWatcher();

    private Server server;
    private ManagedChannel channel;
    private DefaultWorkloadApiClient client;

    @BeforeAll
    static void createKeys() throws Exception {
        key1 = new ECKeyGenerator(Curve.P_256).keyID("key-1").generate();
        key2 = new ECKeyGenerator(Curve.P_256).keyID("key-2").generate();
    }

    @BeforeEach
    void setUp() throws IOException {
        String serverName = InProcessServerBuilder.generateName();
        server = InProcessServerBuilder.forName(serverName).directExecutor().addService(workloadApi).build().start();
        channel = InProcessChannelBuilder.forName(serverName).directExecutor().build();

        SecurityHeaderInterceptor securityHeaderInterceptor = new SecurityHeaderInterceptor();
        client = new DefaultWorkloadApiClient(
                SpiffeWorkloadAPIGrpc.newStub(channel).withInterceptors(securityHeaderInterceptor),
                SpiffeWorkloadAPIGrpc.newBlockingStub(channel).withInterceptors(securityHeaderInterceptor),
                new ManagedChannelWrapper(channel),
                ExponentialBackoffPolicy.builder()
                        .initialDelay(Duration.ofMillis(1))
                        .maxDelay(Duration.ofMillis(1))
                        .maxRetries(5)
                        .build());
    }

    @AfterEach
    void tearDown() throws InterruptedException {
        client.close();
        channel.shutdownNow();
        server.shutdownNow();
        assertTrue(channel.awaitTermination(5, TimeUnit.SECONDS), "in-process channel is still open");
        assertTrue(server.awaitTermination(5, TimeUnit.SECONDS), "in-process server is still running");
    }

    @Test
    void fetchReturnsTheBundleOfEachTrustDomain() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(Workload.WITBundlesResponse.newBuilder()
                .putBundles("spiffe://example.org", jwks(key1))
                .putBundles("spiffe://domain.test", jwks(key2))
                .build()));

        WitBundleSet bundles = client.fetchWitBundles();

        assertEquals(2, bundles.getBundles().size());
        assertEquals(key1.toECPublicKey(),
                bundles.getBundleForTrustDomain(EXAMPLE_ORG).findWitAuthority("key-1"));
        assertEquals(key2.toECPublicKey(),
                bundles.getBundleForTrustDomain(DOMAIN_TEST).findWitAuthority("key-2"));
    }

    @Test
    void fetchFailsWhenTheResponseHasNoBundles() {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(Workload.WITBundlesResponse.getDefaultInstance()));

        assertFetchFailsWith("WIT Bundle response from the Workload API is empty");
    }

    @Test
    void fetchFailsWhenTheServerSendsNoResponse() {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> observer.onCompleted());

        assertFetchFailsWith("WIT Bundle response from the Workload API is empty");
    }

    @Test
    void fetchFailsWhenTheTrustDomainIsInvalid() {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(response("not a trust domain", jwks(key1))));

        assertFetchFailsWith("WIT bundle trust domain could not be processed");
    }

    @Test
    void fetchFailsWhenOneOfTheBundlesIsMalformed() {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(Workload.WITBundlesResponse.newBuilder()
                .putBundles("spiffe://example.org", jwks(key1))
                .putBundles("spiffe://domain.test", "{")
                .build()));

        WitBundleException e = assertThrows(WitBundleException.class, () -> client.fetchWitBundles());

        assertEquals("Error fetching WIT bundles", e.getMessage());
        assertInstanceOf(WitBundleException.class, e.getCause());
    }

    @Test
    void fetchFailsWhenTheWorkloadApiDoesNotSupportWit() {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onError(Status.UNIMPLEMENTED.asRuntimeException()));

        WitBundleException e = assertThrows(WitBundleException.class, () -> client.fetchWitBundles());

        assertEquals("Error fetching WIT bundles", e.getMessage());
        assertEquals(Status.Code.UNIMPLEMENTED, Status.fromThrowable(e.getCause()).getCode());
    }

    @Test
    void watchReceivesEachUpdate() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            observer.onNext(response("spiffe://example.org", jwks(key1)));
            observer.onNext(response("spiffe://example.org", jwks(key2)));
        });

        client.watchWitBundles(watcher);

        assertEquals(Collections.singleton("key-1"), watcher.nextKeyIds());
        assertEquals(Collections.singleton("key-2"), watcher.nextKeyIds());
    }

    @Test
    void watchReceivesAnUpdateThatRemovesTheLastKey() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            observer.onNext(response("spiffe://example.org", jwks(key1)));
            observer.onNext(response("spiffe://example.org", "{\"keys\":[]}"));
        });

        client.watchWitBundles(watcher);

        assertEquals(Collections.singleton("key-1"), watcher.nextKeyIds());
        assertEquals(Collections.emptySet(), watcher.nextKeyIds());
    }

    @Test
    void watchReportsARejectedUpdateAndContinues() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            observer.onNext(response("spiffe://example.org", jwks(key1)));
            observer.onNext(response("spiffe://example.org", "{"));
            observer.onNext(response("spiffe://example.org", jwks(key2)));
        });

        client.watchWitBundles(watcher);

        assertEquals(Collections.singleton("key-1"), watcher.nextKeyIds());
        assertEquals("Error processing WIT bundles update", watcher.nextError().getMessage());
        assertEquals(Collections.singleton("key-2"), watcher.nextKeyIds());
        assertEquals(1, workloadApi.requests.get());
    }

    @Test
    void watchReconnectsWhenTheServerEndsTheStream() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            observer.onNext(response("spiffe://example.org", jwks(requestNumber == 1 ? key1 : key2)));
            if (requestNumber == 1) {
                observer.onCompleted();
            }
        });

        client.watchWitBundles(watcher);

        assertEquals(Collections.singleton("key-1"), watcher.nextKeyIds());
        assertEquals(Collections.singleton("key-2"), watcher.nextKeyIds());
        assertEquals(2, workloadApi.requests.get());
    }

    @Test
    void watchReconnectsAfterARetryableError() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            if (requestNumber == 1) {
                observer.onError(Status.UNAVAILABLE.asRuntimeException());
            } else {
                observer.onNext(response("spiffe://example.org", jwks(key1)));
            }
        });

        client.watchWitBundles(watcher);

        assertEquals(Collections.singleton("key-1"), watcher.nextKeyIds());
        assertEquals(2, workloadApi.requests.get());
    }

    @Test
    void watchReportsPermissionDeniedOnceAndReconnects() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            if (requestNumber != 2) {
                observer.onNext(response("spiffe://example.org", jwks(requestNumber == 1 ? key1 : key2)));
            }
            if (requestNumber <= 2) {
                observer.onError(Status.PERMISSION_DENIED.asRuntimeException());
            }
        });

        client.watchWitBundles(watcher);

        assertEquals(Collections.singleton("key-1"), watcher.nextKeyIds());
        assertEquals("Permission denied for WIT bundles watch", watcher.nextError().getMessage());
        assertEquals(Collections.singleton("key-2"), watcher.nextKeyIds());
        assertEquals(3, workloadApi.requests.get());
    }

    @Test
    void watchEndsWithoutRetryingWhenTheWorkloadApiDoesNotSupportWit() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onError(Status.UNIMPLEMENTED.asRuntimeException()));

        client.watchWitBundles(watcher);

        Throwable error = watcher.nextError();
        assertInstanceOf(WitBundleException.class, error);
        assertEquals("Cancelling WIT bundles watch", error.getMessage());
        assertEquals(Status.Code.UNIMPLEMENTED, Status.fromThrowable(error.getCause()).getCode());
        assertEquals(1, workloadApi.requests.get());
    }

    @Test
    void watchRejectsANullWatcher() {
        NullPointerException e = assertThrows(NullPointerException.class, () -> client.watchWitBundles(null));

        assertEquals("watcher must not be null", e.getMessage());
    }

    @Test
    void watchFailsOnAClosedClient() {
        client.close();

        assertThrows(IllegalStateException.class, () -> client.watchWitBundles(watcher));
        assertEquals(0, workloadApi.requests.get());
    }

    @Test
    void clientsThatDoNotImplementTheMethodsThrowUnsupportedOperationException() {
        WorkloadApiClient otherClient = Mockito.mock(WorkloadApiClient.class, Mockito.CALLS_REAL_METHODS);

        assertThrows(UnsupportedOperationException.class, otherClient::fetchWitBundles);
        assertThrows(UnsupportedOperationException.class, () -> otherClient.watchWitBundles(watcher));
    }

    private void assertFetchFailsWith(String cause) {
        WitBundleException e = assertThrows(WitBundleException.class, () -> client.fetchWitBundles());

        assertEquals("Error fetching WIT bundles", e.getMessage());
        assertInstanceOf(WitBundleException.class, e.getCause());
        assertEquals(cause, e.getCause().getMessage());
    }

    // Like SPIRE, sends the public key without "use".
    private static String jwks(ECKey key) {
        return "{\"keys\":[" + key.toPublicJWK().toJSONString() + "]}";
    }

    private static Workload.WITBundlesResponse response(String trustDomain, String bundle) {
        return Workload.WITBundlesResponse.newBuilder().putBundles(trustDomain, bundle).build();
    }

    // Answers each request, numbered from 1, as the test defines. The stream stays open unless the test ends it.
    private static final class WitBundlesApi extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase {

        private final AtomicInteger requests = new AtomicInteger();
        private volatile BiConsumer<Integer, StreamObserver<Workload.WITBundlesResponse>> answer;

        private void answerEachRequestWith(BiConsumer<Integer, StreamObserver<Workload.WITBundlesResponse>> answer) {
            this.answer = answer;
        }

        @Override
        public void fetchWITBundles(Workload.WITBundlesRequest request,
                                    StreamObserver<Workload.WITBundlesResponse> responseObserver) {
            answer.accept(requests.incrementAndGet(), responseObserver);
        }
    }

    // Keeps updates and errors in the order they arrive.
    private static final class RecordingWatcher implements Watcher<WitBundleSet> {

        private final BlockingQueue<Object> events = new LinkedBlockingQueue<>();

        @Override
        public void onUpdate(WitBundleSet update) {
            events.add(update);
        }

        @Override
        public void onError(Throwable e) {
            events.add(e);
        }

        private Set<String> nextKeyIds() throws Exception {
            WitBundleSet update = assertInstanceOf(WitBundleSet.class, next());
            return update.getBundleForTrustDomain(EXAMPLE_ORG).getWitAuthorities().keySet();
        }

        private Throwable nextError() throws InterruptedException {
            return assertInstanceOf(Throwable.class, next());
        }

        private Object next() throws InterruptedException {
            Object event = events.poll(5, TimeUnit.SECONDS);
            assertNotNull(event, "timed out waiting for the watcher to be called");
            return event;
        }
    }
}
