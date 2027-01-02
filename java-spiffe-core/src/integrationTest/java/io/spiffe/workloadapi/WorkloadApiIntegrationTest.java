package io.spiffe.workloadapi;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.witbundle.WitBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.WitBundleException;
import io.spiffe.exception.WitSvidException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.witsvid.WitSvid;
import io.spiffe.svid.witsvid.WitSvidWithKey;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

// To run these tests there should be a Workload API running, the SPIFFE_ENDPOINT_SOCKET env variable should be defined,
// and there should be a registration entry with a SPIFFE-ID = 'spiffe://example.org/myservice' and a selector unix:uid with
// the user id used to run the process. The WIT tests also need enable_wit_svids = true in the experimental section of
// both the SPIRE Server and Agent configurations.
class WorkloadApiIntegrationTest {

    private WorkloadApiClient client;

    @BeforeEach
    void setup() throws SocketEndpointAddressException {
        client = DefaultWorkloadApiClient.newClient();
    }

    @Test
    void testFetchX509Context() throws X509ContextException, BundleNotFoundException {
        X509Context response = client.fetchX509Context();
        Assertions.assertEquals(response.getDefaultSvid().getSpiffeId(), SpiffeId.parse("spiffe://example.org/myservice"));
        Assertions.assertNotNull(response.getX509BundleSet().getBundleForTrustDomain(TrustDomain.parse("example.org")));
    }

    @Test
    void testFetchJwtBundles() throws BundleNotFoundException, JwtBundleException {
        JwtBundleSet response = client.fetchJwtBundles();
        Assertions.assertNotNull(response.getBundleForTrustDomain(TrustDomain.parse("example.org")));
    }

    @Test
    void testFetchX509Bundles() throws BundleNotFoundException, X509BundleException {
        X509BundleSet response = client.fetchX509Bundles();
        Assertions.assertNotNull(response.getBundleForTrustDomain(TrustDomain.parse("example.org")));
    }

    @Test
    void testFetchJwtSvid() throws JwtSvidException {
        JwtSvid response = client.fetchJwtSvid("audience1", "audience2");
        Assertions.assertEquals(response.getSpiffeId(), SpiffeId.parse("spiffe://example.org/myservice"));
        Assertions.assertTrue(response.getAudience().contains("audience1"));
        Assertions.assertTrue(response.getAudience().contains("audience2"));
        Assertions.assertNotNull(response.getToken());
    }

    @Test
    void testValidateJwtSvid() throws JwtSvidException {
        String token = client.fetchJwtSvid("audience1", "audience2").getToken();

        JwtSvid response = client.validateJwtSvid(token, "audience1");
        Assertions.assertEquals(response.getSpiffeId(), SpiffeId.parse("spiffe://example.org/myservice"));
        Assertions.assertTrue(response.getAudience().contains("audience1"));
        Assertions.assertTrue(response.getAudience().contains("audience2"));
    }

    @Test
    void testValidateJwtSvid_invalid_audience() throws JwtSvidException {
        String token = client.fetchJwtSvid("audience1", "audience2").getToken();

        try {
            client.validateJwtSvid(token, "other");
            Assertions.fail();
        } catch (JwtSvidException e) {
            Assertions.assertEquals("Error validating JWT SVID", e.getMessage());
        }
    }

    @Test
    void testFetchWitSvids() throws WitSvidException {
        List<WitSvidWithKey> response = client.fetchWitSvids();
        Assertions.assertEquals(1, response.size());
        WitSvidWithKey svid = response.get(0);
        Assertions.assertEquals(SpiffeId.parse("spiffe://example.org/myservice"), svid.getWitSvid().getSpiffeId());
        Assertions.assertNotNull(svid.getPrivateKey());
    }

    @Test
    void testFetchWitBundles() throws BundleNotFoundException, WitBundleException {
        WitBundleSet response = client.fetchWitBundles();
        Assertions.assertFalse(
                response.getBundleForTrustDomain(TrustDomain.parse("example.org")).getWitAuthorities().isEmpty());
    }

    @Test
    void testValidateWitSvid() throws Exception {
        String token = client.fetchWitSvids().get(0).getWitSvid().getToken();

        WitSvid response = WitSvid.parseAndValidate(token, client.fetchWitBundles());
        Assertions.assertEquals(SpiffeId.parse("spiffe://example.org/myservice"), response.getSpiffeId());
    }

    @Test
    void testWitSource() throws Exception {
        WitSourceOptions options = WitSourceOptions.builder().initTimeout(Duration.ofSeconds(30)).build();
        try (WitSource source = DefaultWitSource.newSource(options)) {
            String token = source.getWitSvidWithKey().getWitSvid().getToken();

            WitSvid response = WitSvid.parseAndValidate(token, source);
            Assertions.assertEquals(SpiffeId.parse("spiffe://example.org/myservice"), response.getSpiffeId());
        }
    }
}
