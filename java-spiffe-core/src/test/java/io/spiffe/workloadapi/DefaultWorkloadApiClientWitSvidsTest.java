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
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import io.spiffe.exception.WitSvidException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.witsvid.WitSvidWithKey;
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
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultWorkloadApiClientWitSvidsTest {

    private static final String MY_SERVICE = "spiffe://example.org/myservice";
    private static final String PARTNER_API = "spiffe://example.org/partner-api";

    private static ECKey authority;
    private static ECKey workloadKey;

    private final WitSvidsApi workloadApi = new WitSvidsApi();
    private final RecordingWatcher watcher = new RecordingWatcher();

    private Server server;
    private ManagedChannel channel;
    private DefaultWorkloadApiClient client;

    @BeforeAll
    static void createKeys() throws Exception {
        authority = new ECKeyGenerator(Curve.P_256).keyID("authority").generate();
        workloadKey = new ECKeyGenerator(Curve.P_256).algorithm(JWSAlgorithm.ES256).generate();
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
                        .initialDelay(Duration.ofMillis(1)).maxDelay(Duration.ofMillis(1)).maxRetries(5).build());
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
    void fetchReturnsEachWitSvidWithItsKeyAndHint() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(response(svid(MY_SERVICE, "internal"), svid(PARTNER_API, "external"))));

        List<WitSvidWithKey> svids = client.fetchWitSvids();

        assertEquals(Arrays.asList(MY_SERVICE, PARTNER_API), spiffeIds(svids));
        assertEquals("internal", svids.get(0).getHint());
        assertEquals("external", svids.get(1).getHint());
        assertEquals(workloadKey.toECPrivateKey(), svids.get(0).getPrivateKey());
        assertEquals("", workloadApi.requestedSpiffeId);
        assertThrows(UnsupportedOperationException.class, svids::clear);
    }

    @Test
    void fetchBySpiffeIdSendsItToTheWorkloadApi() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(response(svid(PARTNER_API, ""))));

        List<WitSvidWithKey> svids = client.fetchWitSvids(SpiffeId.parse(PARTNER_API));

        assertEquals(Collections.singletonList(PARTNER_API), spiffeIds(svids));
        assertEquals(PARTNER_API, workloadApi.requestedSpiffeId);
    }

    @Test
    void fetchBySpiffeIdRejectsNull() {
        assertThrows(NullPointerException.class, () -> client.fetchWitSvids(null));
    }

    @Test
    void fetchKeepsOnlyTheFirstWitSvidWithTheSameHint() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(response(svid(MY_SERVICE, "internal"), svid(PARTNER_API, "internal"))));

        assertEquals(Collections.singletonList(MY_SERVICE), spiffeIds(client.fetchWitSvids()));
    }

    @Test
    void fetchKeepsAllTheWitSvidsWithoutHint() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(response(svid(MY_SERVICE, ""), svid(PARTNER_API, ""))));

        assertEquals(Arrays.asList(MY_SERVICE, PARTNER_API), spiffeIds(client.fetchWitSvids()));
    }

    @Test
    void fetchFailsWhenThereAreNoWitSvids() {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> observer.onNext(response()));

        assertEquals("WIT-SVID response from the Workload API is empty", fetchFailure().getMessage());
    }

    @Test
    void fetchFailsWhenTheServerSendsNoResponse() {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> observer.onCompleted());

        assertEquals("WIT-SVID response from the Workload API is empty", fetchFailure().getMessage());
    }

    @Test
    void fetchFailsWhenOneOfTheWitSvidsIsNotValid() {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onNext(response(svid(MY_SERVICE, ""), Workload.WITSVID.getDefaultInstance())));

        assertInstanceOf(WitSvidException.class, fetchFailure());
    }

    @Test
    void fetchFailsWhenTheWorkloadApiDoesNotSupportWit() {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onError(Status.UNIMPLEMENTED.asRuntimeException()));

        assertEquals(Status.Code.UNIMPLEMENTED, Status.fromThrowable(fetchFailure()).getCode());
    }

    @Test
    void watchReportsARejectedUpdateAndContinues() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            observer.onNext(response(svid(MY_SERVICE, "")));
            observer.onNext(response(Workload.WITSVID.getDefaultInstance()));
            observer.onNext(response(svid(PARTNER_API, "")));
        });

        client.watchWitSvids(watcher);

        assertEquals(Collections.singletonList(MY_SERVICE), watcher.nextSpiffeIds());
        assertEquals("Error processing WIT-SVIDs update", watcher.nextError().getMessage());
        assertEquals(Collections.singletonList(PARTNER_API), watcher.nextSpiffeIds());
        assertEquals(1, workloadApi.requests.get());
    }

    @Test
    void watchReconnectsWhenTheServerEndsTheStream() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            observer.onNext(response(svid(requestNumber == 1 ? MY_SERVICE : PARTNER_API, "")));
            if (requestNumber == 1) {
                observer.onCompleted();
            }
        });

        client.watchWitSvids(watcher);

        assertEquals(Collections.singletonList(MY_SERVICE), watcher.nextSpiffeIds());
        assertEquals(Collections.singletonList(PARTNER_API), watcher.nextSpiffeIds());
        assertEquals(2, workloadApi.requests.get());
    }

    // Requests 1 and 2 end with "permission denied", but the watcher is told only once.
    @Test
    void watchReportsPermissionDeniedOnceAndReconnects() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) -> {
            if (requestNumber != 2) {
                observer.onNext(response(svid(requestNumber == 1 ? MY_SERVICE : PARTNER_API, "")));
            }
            if (requestNumber <= 2) {
                observer.onError(Status.PERMISSION_DENIED.asRuntimeException());
            }
        });

        client.watchWitSvids(watcher);

        assertEquals(Collections.singletonList(MY_SERVICE), watcher.nextSpiffeIds());
        assertEquals("Permission denied for WIT-SVIDs watch", watcher.nextError().getMessage());
        assertEquals(Collections.singletonList(PARTNER_API), watcher.nextSpiffeIds());
        assertEquals(3, workloadApi.requests.get());
    }

    @Test
    void watchEndsWithoutRetryingWhenTheWorkloadApiDoesNotSupportWit() throws Exception {
        workloadApi.answerEachRequestWith((requestNumber, observer) ->
                observer.onError(Status.UNIMPLEMENTED.asRuntimeException()));

        client.watchWitSvids(watcher);

        Throwable error = watcher.nextError();
        assertInstanceOf(WitSvidException.class, error);
        assertEquals("Cancelling WIT-SVIDs watch", error.getMessage());
        assertEquals(1, workloadApi.requests.get());
    }

    @Test
    void watchRejectsANullWatcher() {
        assertThrows(NullPointerException.class, () -> client.watchWitSvids(null));
    }

    @Test
    void watchFailsOnAClosedClient() {
        client.close();

        assertThrows(IllegalStateException.class, () -> client.watchWitSvids(watcher));
        assertEquals(0, workloadApi.requests.get());
    }

    @Test
    void clientsThatDoNotImplementTheMethodsThrowUnsupportedOperationException() {
        WorkloadApiClient otherClient = Mockito.mock(WorkloadApiClient.class, Mockito.CALLS_REAL_METHODS);

        assertThrows(UnsupportedOperationException.class, otherClient::fetchWitSvids);
        assertThrows(UnsupportedOperationException.class,
                () -> otherClient.fetchWitSvids(SpiffeId.parse(MY_SERVICE)));
        assertThrows(UnsupportedOperationException.class, () -> otherClient.watchWitSvids(watcher));
    }

    // Returns the cause of the exception that fetchWitSvids throws.
    private Throwable fetchFailure() {
        WitSvidException e = assertThrows(WitSvidException.class, () -> client.fetchWitSvids());
        assertEquals("Error fetching WIT-SVIDs", e.getMessage());
        return e.getCause();
    }

    private static List<String> spiffeIds(List<WitSvidWithKey> svids) {
        return svids.stream().map(svid -> svid.getWitSvid().getSpiffeId().toString()).collect(Collectors.toList());
    }

    private static Workload.WITSVIDResponse response(Workload.WITSVID... svids) {
        return Workload.WITSVIDResponse.newBuilder().addAllSvids(Arrays.asList(svids)).build();
    }

    private static Workload.WITSVID svid(String spiffeId, String hint) {
        return Workload.WITSVID.newBuilder()
                .setSpiffeId(spiffeId)
                .setWitSvid(token(spiffeId))
                .setWitSvidKey(workloadKey.toJSONString())
                .setHint(hint)
                .build();
    }

    private static String token(String spiffeId) {
        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .type(new JOSEObjectType("wit+jwt")).keyID(authority.getKeyID()).build(),
                    new JWTClaimsSet.Builder()
                            .subject(spiffeId)
                            .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                            .claim("cnf", Collections.singletonMap("jwk", workloadKey.toPublicJWK().toJSONObject()))
                            .build());
            jwt.sign(new ECDSASigner(authority));
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // A fake Workload API. It answers each request, numbered from 1, as the test defines. The stream stays open unless
    // the test ends it.
    private static final class WitSvidsApi extends SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase {

        private final AtomicInteger requests = new AtomicInteger();
        private volatile String requestedSpiffeId;
        private volatile BiConsumer<Integer, StreamObserver<Workload.WITSVIDResponse>> answer;

        private void answerEachRequestWith(BiConsumer<Integer, StreamObserver<Workload.WITSVIDResponse>> answer) {
            this.answer = answer;
        }

        @Override
        public void fetchWITSVID(Workload.WITSVIDRequest request,
                                 StreamObserver<Workload.WITSVIDResponse> responseObserver) {
            requestedSpiffeId = request.getSpiffeId();
            answer.accept(requests.incrementAndGet(), responseObserver);
        }
    }

    // Keeps updates and errors in the order they arrive.
    private static final class RecordingWatcher implements Watcher<List<WitSvidWithKey>> {

        private final BlockingQueue<Object> events = new LinkedBlockingQueue<>();

        @Override
        public void onUpdate(List<WitSvidWithKey> update) {
            events.add(spiffeIds(update));
        }

        @Override
        public void onError(Throwable e) {
            events.add(e);
        }

        private Object nextSpiffeIds() throws InterruptedException {
            return next();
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
