package io.spiffe.workloadapi;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.witbundle.WitBundleSet;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.JwtBundleException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.exception.WitBundleException;
import io.spiffe.exception.WitSvidException;
import io.spiffe.exception.X509BundleException;
import io.spiffe.exception.X509ContextException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.witsvid.WitSvidWithKey;

import java.io.Closeable;
import java.util.List;

/**
 * Represents a client to interact with the Workload API.
 * <p>
 * Supports one-shot calls and watch updates for X.509, JWT and WIT SVIDs and bundles.
 */
public interface WorkloadApiClient extends Closeable {

    /**
     * Fetches an X.509 context on a one-shot blocking call.
     *
     * @return an instance of a {@link X509Context} containing the X.509 materials fetched from the Workload API
     * @throws X509ContextException if there is an error fetching or processing the X.509 context
     */
    X509Context fetchX509Context() throws X509ContextException;

    /**
     * Watches for X.509 context updates.
     * <p>
     * A new Stream to the Workload API is opened for each call to this method, so that the client starts getting
     * updates immediately after the Stream is ready and doesn't have to wait until the Workload API dispatches
     * the next update based on the SVIDs TTL.
     * See {@link DefaultWorkloadApiClient} for retry and error callback behavior.
     *
     * @param watcher an instance that implements a {@link Watcher}.
     */
    void watchX509Context(Watcher<X509Context> watcher);

    /**
     * Fetches the X.509 bundles on a one-shot blocking call.
     *
     * @return an instance of a {@link X509BundleSet} containing the X.509 bundles keyed by TrustDomain
     * @throws X509BundleException if there is an error fetching or processing the X.509 bundles
     */
    X509BundleSet fetchX509Bundles() throws X509BundleException;

    /**
     * Watches for X.509 bundles updates.
     * <p>
     * A new Stream to the Workload API is opened for each call to this method, so that the client starts getting
     * updates immediately after the Stream is ready and doesn't have to wait until the Workload API dispatches
     * the next update.
     * See {@link DefaultWorkloadApiClient} for retry and error callback behavior.
     *
     * @param watcher an instance that implements a {@link Watcher} for {@link X509BundleSet}.
     */
    void watchX509Bundles(Watcher<X509BundleSet> watcher);

    /**
     * Fetches a SPIFFE JWT-SVID on one-shot blocking call.
     *
     * @param audience      the audience of the JWT-SVID
     * @param extraAudience the extra audience for the JWT_SVID
     * @return an instance of a {@link JwtSvid}
     * @throws JwtSvidException if there is an error fetching or processing the JWT from the Workload API
     */
    JwtSvid fetchJwtSvid(String audience, String... extraAudience) throws JwtSvidException;

    /**
     * Fetches a SPIFFE JWT-SVID on one-shot blocking call.
     *
     * @param subject       a SPIFFE ID
     * @param audience      the audience of the JWT-SVID
     * @param extraAudience the extra audience for the JWT_SVID
     * @return an instance of a {@link JwtSvid}
     * @throws JwtSvidException if there is an error fetching or processing the JWT from the Workload API
     */
    JwtSvid fetchJwtSvid(SpiffeId subject, String audience, String... extraAudience) throws JwtSvidException;

    /**
     * Fetches all SPIFFE JWT-SVIDs on one-shot blocking call.
     *
     * @param audience      the audience of the JWT-SVID
     * @param extraAudience the extra audience for the JWT_SVID
     * @return all of {@link JwtSvid} object
     * @throws JwtSvidException if there is an error fetching or processing the JWT from the Workload API
     */
    List<JwtSvid> fetchJwtSvids(String audience, String... extraAudience) throws JwtSvidException;

    /**
     * Fetches a SPIFFE JWT-SVID on one-shot blocking call.
     *
     * @param subject       a SPIFFE ID
     * @param audience      the audience of the JWT-SVID
     * @param extraAudience the extra audience for the JWT_SVID
     * @return all of {@link JwtSvid} objectÏ
     * @throws JwtSvidException if there is an error fetching or processing the JWT from the Workload API
     */
    List<JwtSvid> fetchJwtSvids(SpiffeId subject, String audience, String... extraAudience) throws JwtSvidException;

    /**
     * Fetches the JWT bundles for JWT-SVID validation, keyed by trust domain.
     *
     * @return an instance of a {@link JwtBundleSet}
     * @throws JwtBundleException when there is an error getting or processing the response from the Workload API
     */
    JwtBundleSet fetchJwtBundles() throws JwtBundleException;

    /**
     * Validates the JWT-SVID token. The parsed and validated JWT-SVID is returned.
     *
     * @param token    JWT token
     * @param audience audience of the JWT
     * @return a {@link JwtSvid} if the token and audience could be validated.
     * @throws JwtSvidException when the token cannot be validated with the audience
     */
    JwtSvid validateJwtSvid(String token, String audience) throws JwtSvidException;

    /**
     * Watches for JWT bundles updates.
     * <p>
     * A new Stream to the Workload API is opened for each call to this method, so that the client starts getting
     * updates immediately after the Stream is ready and doesn't have to wait until the Workload API dispatches
     * the next update based on the SVIDs TTL.
     * See {@link DefaultWorkloadApiClient} for retry and error callback behavior.
     *
     * @param watcher receives the update for JwtBundles.
     */
    void watchJwtBundles(Watcher<JwtBundleSet> watcher);

    /**
     * Fetches all the WIT-SVIDs of this workload, each with its private key.
     * <p>
     * If several WIT-SVIDs have the same hint, only the first one is returned.
     * <p>
     * The default implementation throws {@link UnsupportedOperationException}.
     *
     * @return the WIT-SVIDs of this workload, at least one
     * @throws WitSvidException when there is an error getting or processing the response from the Workload API,
     *                          or when the Workload API does not support WIT-SVIDs
     */
    default List<WitSvidWithKey> fetchWitSvids() throws WitSvidException {
        throw new UnsupportedOperationException("This client does not support WIT-SVIDs");
    }

    /**
     * Fetches the WIT-SVIDs of this workload for one of its SPIFFE IDs, each with its private key.
     * <p>
     * If several WIT-SVIDs have the same hint, only the first one is returned.
     * <p>
     * The default implementation throws {@link UnsupportedOperationException}.
     *
     * @param subject the SPIFFE ID, which must be one that this workload is entitled to
     * @return the WIT-SVIDs for the SPIFFE ID, at least one
     * @throws WitSvidException when there is an error getting or processing the response from the Workload API,
     *                          or when the Workload API does not support WIT-SVIDs
     */
    default List<WitSvidWithKey> fetchWitSvids(SpiffeId subject) throws WitSvidException {
        throw new UnsupportedOperationException("This client does not support WIT-SVIDs");
    }

    /**
     * Watches for updates of the WIT-SVIDs of this workload. Each update has all of them, as in
     * {@link #fetchWitSvids()}.
     * <p>
     * A new Stream to the Workload API is opened for each call to this method, so that the client starts getting
     * updates immediately after the Stream is ready and doesn't have to wait until the Workload API dispatches
     * the next update based on the SVIDs TTL.
     * See {@link DefaultWorkloadApiClient} for retry and error callback behavior.
     * <p>
     * The default implementation throws {@link UnsupportedOperationException}.
     *
     * @param watcher receives the updates for the WIT-SVIDs
     */
    default void watchWitSvids(Watcher<List<WitSvidWithKey>> watcher) {
        throw new UnsupportedOperationException("This client does not support WIT-SVIDs");
    }

    /**
     * Fetches the WIT bundles for WIT-SVID validation, keyed by trust domain.
     * <p>
     * The default implementation throws {@link UnsupportedOperationException}.
     *
     * @return an instance of a {@link WitBundleSet}
     * @throws WitBundleException when there is an error getting or processing the response from the Workload API,
     *                            or when the Workload API does not support WIT-SVIDs
     */
    default WitBundleSet fetchWitBundles() throws WitBundleException {
        throw new UnsupportedOperationException("This client does not support WIT bundles");
    }

    /**
     * Watches for WIT bundles updates.
     * <p>
     * A new Stream to the Workload API is opened for each call to this method, so that the client starts getting
     * updates immediately after the Stream is ready and doesn't have to wait until the Workload API dispatches
     * the next update.
     * See {@link DefaultWorkloadApiClient} for retry and error callback behavior.
     * <p>
     * The default implementation throws {@link UnsupportedOperationException}.
     *
     * @param watcher receives the updates for the WIT bundles
     */
    default void watchWitBundles(Watcher<WitBundleSet> watcher) {
        throw new UnsupportedOperationException("This client does not support WIT bundles");
    }
}
