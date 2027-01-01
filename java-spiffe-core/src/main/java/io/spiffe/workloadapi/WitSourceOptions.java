package io.spiffe.workloadapi;

import io.spiffe.svid.witsvid.WitSvidWithKey;

import java.time.Duration;
import java.util.List;
import java.util.function.Function;

/**
 * Options to configure a {@link WitSource}. All of them are optional.
 */
public final class WitSourceOptions {

    private final String spiffeSocketPath;
    private final Duration initTimeout;
    private final WorkloadApiClient workloadApiClient;
    private final Function<List<WitSvidWithKey>, WitSvidWithKey> svidPicker;

    private WitSourceOptions(Builder builder) {
        this.spiffeSocketPath = builder.spiffeSocketPath;
        this.initTimeout = builder.initTimeout;
        this.workloadApiClient = builder.workloadApiClient;
        this.svidPicker = builder.svidPicker;
    }

    public static Builder builder() {
        return new Builder();
    }

    String getSpiffeSocketPath() {
        return spiffeSocketPath;
    }

    Duration getInitTimeout() {
        return initTimeout;
    }

    WorkloadApiClient getWorkloadApiClient() {
        return workloadApiClient;
    }

    Function<List<WitSvidWithKey>, WitSvidWithKey> getSvidPicker() {
        return svidPicker;
    }

    public static final class Builder {

        private String spiffeSocketPath;
        private Duration initTimeout;
        private WorkloadApiClient workloadApiClient;
        private Function<List<WitSvidWithKey>, WitSvidWithKey> svidPicker;

        private Builder() {
        }

        /**
         * Sets the address of the Workload API. If it is not set, the default address is used.
         *
         * @param spiffeSocketPath the address of the Workload API
         * @return this builder
         */
        public Builder spiffeSocketPath(String spiffeSocketPath) {
            this.spiffeSocketPath = spiffeSocketPath;
            return this;
        }

        /**
         * Sets how long to wait for the first WIT-SVID and bundles when the source is created. It is a maximum: the
         * source is returned as soon as both arrive.
         * <p>
         * If it is not set, it is read from the system property {@code spiffe.newWitSource.timeout}. If that is not set
         * either, or the timeout is zero, there is no time limit.
         *
         * @param initTimeout the maximum time to wait
         * @return this builder
         */
        public Builder initTimeout(Duration initTimeout) {
            this.initTimeout = initTimeout;
            return this;
        }

        /**
         * Sets the client to use. The source does not close it, so it can be shared with other sources. If it is not
         * set, the source creates a client and closes it when the source is closed.
         *
         * @param workloadApiClient the client to use
         * @return this builder
         */
        public Builder workloadApiClient(WorkloadApiClient workloadApiClient) {
            this.workloadApiClient = workloadApiClient;
            return this;
        }

        /**
         * Sets the function that chooses the WIT-SVID to use when the Workload API returns more than one, for example
         * by its hint. If it is not set, the first one is used.
         * <p>
         * An update for which the function returns null or throws a {@link RuntimeException} is rejected: the source
         * keeps its current WIT-SVID, or fails to initialize if it is the first update.
         *
         * @param svidPicker the function that chooses the WIT-SVID
         * @return this builder
         */
        public Builder svidPicker(Function<List<WitSvidWithKey>, WitSvidWithKey> svidPicker) {
            this.svidPicker = svidPicker;
            return this;
        }

        public WitSourceOptions build() {
            return new WitSourceOptions(this);
        }
    }
}
