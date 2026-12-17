package org.kapunsdk.wallet

import org.kapunsdk.util.LogPriority
import org.kapunsdk.util.log.RustToKotlinLogSink
import org.kapunsdk.util.log.bridgeRustLogsToKotlin

/**
 * Implements each component's local callback interface. The interfaces intentionally have the
 * same method shape, but must remain distinct so every native library initializes and uses its
 * own UniFFI callback vtable.
 */
private object ComponentRustLogSink :
    org.kapunsdk.crypto.RustLogSink,
    org.kapunsdk.issuance.RustLogSink,
    org.kapunsdk.dcql.RustLogSink,
    org.kapunsdk.wallet.RustLogSink {
    override fun log(
        priority: LogPriority,
        tag: String,
        message: String,
    ): Boolean = RustToKotlinLogSink.log(priority, tag, message)
}

/**
 * Every Rust crate that has its own `log_warn!`/`log_error!`/`log_debug!` call sites compiles to
 * its own native library, each statically linking a *private* copy of `kapun_util_rust`'s log
 * module (own copy of the sink slot, own copy of `log(...)`) - see `kapun-util/rust/src/log.rs`.
 * Registering a sink only on `kapun_util_rust`'s own binding ([bridgeRustLogsToKotlin]) therefore
 * doesn't reach any of the others; each crate below exports its own `registerLogSink` (a thin
 * forward to the same underlying function, just linked into that crate's own library) for exactly
 * this reason. Called once from each platform's `KapunSdk.initialize()`.
 */
internal fun bridgeAllRustLogSinks() {
    bridgeRustLogsToKotlin()
    org.kapunsdk.crypto.registerLogSink(ComponentRustLogSink)
    org.kapunsdk.issuance.registerLogSink(ComponentRustLogSink)
    org.kapunsdk.dcql.registerLogSink(ComponentRustLogSink)
    org.kapunsdk.wallet.registerLogSink(ComponentRustLogSink)
}
