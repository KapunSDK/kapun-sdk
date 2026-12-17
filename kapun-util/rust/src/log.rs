/* Copyright 2024 Ubique Innovation AG

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
 */

//! Logging facilities shared by every crate in this workspace.
//!
//! By default nothing is logged: a host app registers a [RustLogSink] (typically once, at startup,
//! e.g. via the Kotlin `KapunSdk.initialize(logSink = ...)`) to receive these messages through
//! its own logging pipeline. Without a registered sink, `log(...)` and the `log_*!` macros are
//! no-ops.

use std::sync::{Arc, Mutex, OnceLock};

pub const LOG_TAG_FIDO_CLIENT: &str = "Rust_FidoClient";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum LogPriority {
    UNKNOWN = 0,
    DEFAULT,
    VERBOSE,
    DEBUG,
    INFO,
    WARN,
    ERROR,
    FATAL,
    SILENT,
}

/// Receives log messages produced by this SDK. Implement this on the host side (Kotlin/Swift)
/// and register it once via [register_log_sink] - typically from `KapunSdk.initialize`.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait RustLogSink: Send + Sync {
    // The acknowledgement is ignored. A bool avoids UniFFI's void* return slot, whose
    // nullability is inconsistent between generated Kotlin/Native bindings and cinterop for ().
    fn log(&self, priority: LogPriority, tag: String, message: String) -> bool;
}

/// Defines a component-local UniFFI log callback and adapts it to this crate's [RustLogSink].
///
/// A final Kotlin/Native binary can contain multiple Rust static libraries that each embed a
/// differently-featured copy of `kapun-util-rust`. Passing this crate's exported callback trait
/// into those other libraries is unsound: Apple's linker may resolve the shared callback-vtable
/// initializer to a different embedded copy than the one that later owns the callback. Keeping
/// the foreign callback type in the consuming component ensures that its vtable and callback
/// handler always come from the same native library.
#[macro_export]
macro_rules! export_log_sink_bridge {
    () => {
        #[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
        pub trait RustLogSink: Send + Sync {
            fn log(&self, priority: $crate::log::LogPriority, tag: String, message: String)
                -> bool;
        }

        struct LocalLogSink(std::sync::Arc<dyn RustLogSink>);

        impl $crate::log::RustLogSink for LocalLogSink {
            fn log(
                &self,
                priority: $crate::log::LogPriority,
                tag: String,
                message: String,
            ) -> bool {
                self.0.log(priority, tag, message)
            }
        }

        #[cfg_attr(feature = "uniffi", uniffi::export)]
        pub fn register_log_sink(sink: std::sync::Arc<dyn RustLogSink>) {
            $crate::log::register_log_sink(std::sync::Arc::new(LocalLogSink(sink)));
        }

        #[cfg_attr(feature = "uniffi", uniffi::export)]
        pub fn clear_log_sink() {
            $crate::log::clear_log_sink();
        }
    };
}

fn sink_slot() -> &'static Mutex<Option<Arc<dyn RustLogSink>>> {
    static SINK: OnceLock<Mutex<Option<Arc<dyn RustLogSink>>>> = OnceLock::new();
    SINK.get_or_init(|| Mutex::new(None))
}

/// Registers the [RustLogSink] that receives every subsequent `log(...)`/`log_*!` call from this
/// process, replacing any previously registered one.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn register_log_sink(sink: Arc<dyn RustLogSink>) {
    *sink_slot().lock().unwrap() = Some(sink);
}

/// Unregisters the current [RustLogSink], if any; subsequent log calls become no-ops again.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn clear_log_sink() {
    *sink_slot().lock().unwrap() = None;
}

#[macro_export]
macro_rules! log_warn {
    ($tag:expr, $msg:expr) => {
        $crate::log::log($crate::log::LogPriority::WARN, $tag, $msg);
    };
}

#[macro_export]
macro_rules! log_error {
    ($tag:expr, $msg:expr) => {
        $crate::log::log($crate::log::LogPriority::ERROR, $tag, $msg);
    };
}

#[macro_export]
macro_rules! log_debug {
    ($tag:expr, $msg:expr) => {
        $crate::log::log($crate::log::LogPriority::DEBUG, $tag, $msg);
    };
}

/// Forwards a log message to the registered [RustLogSink], if any; otherwise a no-op.
pub fn log(priority: LogPriority, tag: &str, text: &str) {
    if let Some(sink) = sink_slot().lock().unwrap().as_ref() {
        sink.log(priority, tag.to_string(), text.to_string());
    }
}

/// Logs one deterministic message through the `log_debug!` macro/[RustLogSink] path, independent of
/// any SDK feature or error path actually firing. Call this once after registering a sink (e.g.
/// right after `KapunSdk.initialize(logSink = ...)`) to confirm Rust-originated logs really do
/// reach it, without needing to trigger a specific credential flow first.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn log_bridge_confirmation() {
    log_debug!("KapunSdk", "Rust log bridge active");
}
