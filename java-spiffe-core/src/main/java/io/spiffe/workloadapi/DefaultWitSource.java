package io.spiffe.workloadapi;

import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.bundle.witbundle.WitBundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.exception.WatcherException;
import io.spiffe.exception.WitSourceException;
import io.spiffe.exception.WitSvidException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.witsvid.WitSvidWithKey;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

import static io.spiffe.workloadapi.internal.ThreadUtils.await;

/**
 * Represents a source of a WIT-SVID and WIT bundles maintained via the Workload API.
 * <p>
 * It keeps both in memory and replaces them whenever the Workload API sends an update. If an update fails, it keeps
 * the current ones. If the Workload API stays unavailable, the WIT-SVID can therefore expire.
 */
public final class DefaultWitSource implements WitSource {

    private static final Logger log = Logger.getLogger(DefaultWitSource.class.getName());

    private static final String TIMEOUT_SYSTEM_PROPERTY = "spiffe.newWitSource.timeout";
    private static final Duration DEFAULT_TIMEOUT = Duration.parse(System.getProperty(TIMEOUT_SYSTEM_PROPERTY, "PT0S"));

    // Each one is null until its first update, which newSource waits for.
    private volatile WitSvidWithKey svid;
    private volatile WitBundleSet bundles;

    private final WorkloadApiClient workloadApiClient;
    private final Function<List<WitSvidWithKey>, WitSvidWithKey> picker;
    // true when this source created the client and is therefore responsible for closing it
    private final boolean ownsClient;
    private final AtomicBoolean closed = new AtomicBoolean();

    private DefaultWitSource(final WorkloadApiClient workloadApiClient,
                             final Function<List<WitSvidWithKey>, WitSvidWithKey> picker,
                             final boolean ownsClient) {
        this.workloadApiClient = workloadApiClient;
        this.picker = picker;
        this.ownsClient = ownsClient;
    }

    /**
     * Creates a new WIT source with the default options. See {@link #newSource(WitSourceOptions)}.
     *
     * @return a source with the WIT-SVID and bundles initialized
     * @throws SocketEndpointAddressException if the address to the Workload API is not valid
     * @throws WitSourceException             if the source could not be initialized
     */
    public static WitSource newSource() throws SocketEndpointAddressException, WitSourceException {
        return newSource(WitSourceOptions.builder().build());
    }

    /**
     * Creates a new WIT source. It blocks until both the WIT-SVID and the bundles have been received from the Workload
     * API, or until the timeout has expired.
     * <p>
     * With the default client, {@code PERMISSION_DENIED} is retried with backoff, so without a timeout an unregistered
     * workload can wait indefinitely.
     *
     * @param options {@link WitSourceOptions}
     * @return a source with the WIT-SVID and bundles initialized
     * @throws SocketEndpointAddressException if the address to the Workload API is not valid
     * @throws WitSourceException             if the source could not be initialized, the timeout expired, or the
     *                                        calling thread was interrupted while waiting, in which case its interrupt
     *                                        status is set
     */
    public static WitSource newSource(WitSourceOptions options)
            throws SocketEndpointAddressException, WitSourceException {
        Objects.requireNonNull(options, "options must not be null");

        final Duration initTimeout = options.getInitTimeout() != null ? options.getInitTimeout() : DEFAULT_TIMEOUT;
        final boolean ownsClient = options.getWorkloadApiClient() == null;
        final WorkloadApiClient workloadApiClient = ownsClient
                ? createClient(options)
                : options.getWorkloadApiClient();

        final DefaultWitSource witSource =
                new DefaultWitSource(workloadApiClient, options.getSvidPicker(), ownsClient);
        try {
            witSource.init(initTimeout);
        } catch (Exception e) {
            witSource.close();
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new WitSourceException("Error creating WIT source", e);
        }
        return witSource;
    }

    /**
     * Returns the current WIT-SVID of this workload, with its private key. Get it again for each use, because it
     * changes when the Workload API rotates it.
     *
     * @return a {@link WitSvidWithKey}
     * @throws IllegalStateException if the source is closed
     */
    @Override
    public WitSvidWithKey getWitSvidWithKey() {
        checkNotClosed();
        return svid;
    }

    /**
     * Returns the current WIT bundle for a given trust domain.
     *
     * @param trustDomain the trust domain of the bundle
     * @return a {@link WitBundle}
     * @throws BundleNotFoundException if there is no bundle for the trust domain
     * @throws IllegalStateException   if the source is closed
     */
    @Override
    public WitBundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        checkNotClosed();
        return bundles.getBundleForTrustDomain(trustDomain);
    }

    /**
     * Closes this source. The other methods throw an {@link IllegalStateException} afterwards.
     * <p>
     * It closes the Workload API client only if this source created it. A client set in the options is left open, along
     * with the watches that this source registered on it.
     */
    @Override
    public void close() {
        // Marked closed first, so that the watchers recognize the errors that closing the client causes.
        if (!closed.compareAndSet(false, true) || !ownsClient) {
            return;
        }
        try {
            workloadApiClient.close();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private void init(final Duration timeout) throws TimeoutException, InterruptedException {
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> initError = new AtomicReference<>();
        watchSvids(done, initError);
        watchBundles(done, initError);

        if (!await(done, timeout)) {
            throw new TimeoutException("Timeout waiting for the WIT-SVID and bundles");
        }
        final Throwable error = initError.get();
        if (error != null) {
            throw new WatcherException("Error fetching the WIT-SVID and bundles", error);
        }
    }

    private void watchSvids(final CountDownLatch done, final AtomicReference<Throwable> initError) {
        workloadApiClient.watchWitSvids(new Watcher<List<WitSvidWithKey>>() {
            @Override
            public void onUpdate(final List<WitSvidWithKey> update) {
                try {
                    svid = pickSvid(update);
                } catch (RuntimeException e) {
                    // An exception escaping here would cancel the watch, and later updates would never be applied.
                    onError(new WitSvidException("Error selecting a WIT-SVID from the update", e));
                    return;
                }
                log.log(Level.INFO, "Received WIT-SVID update: {0}", svid.getWitSvid().getSpiffeId());
                finishInitWhenReady(done);
            }

            @Override
            public void onError(final Throwable error) {
                logError("WIT-SVIDs", error);
                if (svid == null) {
                    failInit(error, done, initError);
                }
            }
        });
    }

    private void watchBundles(final CountDownLatch done, final AtomicReference<Throwable> initError) {
        workloadApiClient.watchWitBundles(new Watcher<WitBundleSet>() {
            @Override
            public void onUpdate(final WitBundleSet update) {
                bundles = update;
                log.log(Level.INFO, "Received WIT bundles update");
                finishInitWhenReady(done);
            }

            @Override
            public void onError(final Throwable error) {
                logError("WIT bundles", error);
                if (bundles == null) {
                    failInit(error, done, initError);
                }
            }
        });
    }

    private WitSvidWithKey pickSvid(final List<WitSvidWithKey> svids) {
        final WitSvidWithKey picked = picker == null ? svids.get(0) : picker.apply(svids);
        if (picked == null) {
            throw new IllegalStateException("The SVID picker returned null");
        }
        return picked;
    }

    private void finishInitWhenReady(final CountDownLatch done) {
        if (svid != null && bundles != null) {
            done.countDown();
        }
    }

    private static void failInit(final Throwable error, final CountDownLatch done,
                                 final AtomicReference<Throwable> initError) {
        initError.compareAndSet(null, error);
        done.countDown();
    }

    private void logError(final String watchName, final Throwable error) {
        if (closed.get()) {
            log.log(Level.FINE, watchName + " watch ended after the source was closed", error);
        } else {
            log.log(Level.SEVERE, "Error in " + watchName + " watcher", error);
        }
    }

    private void checkNotClosed() {
        if (closed.get()) {
            throw new IllegalStateException("WIT source is closed");
        }
    }

    private static WorkloadApiClient createClient(final WitSourceOptions options)
            throws SocketEndpointAddressException {
        return DefaultWorkloadApiClient.newClient(DefaultWorkloadApiClient.ClientOptions.builder()
                .spiffeSocketPath(options.getSpiffeSocketPath())
                .build());
    }
}
