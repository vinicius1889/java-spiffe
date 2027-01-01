package io.spiffe.workloadapi;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.witbundle.WitBundle;
import io.spiffe.svid.witsvid.WitSvidSource;

import java.io.Closeable;

/**
 * Source of WIT-SVIDs and WIT bundles.
 *
 * @see WitSvidSource
 * @see BundleSource
 * @see WitBundle
 */
public interface WitSource extends WitSvidSource, BundleSource<WitBundle>, Closeable {
}
