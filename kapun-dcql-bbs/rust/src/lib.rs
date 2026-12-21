pub mod bbs;

#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn bbs_json(payload: &str) -> Option<String> {
    let Ok(result) = rdf_util::from_str(payload) else {
        return None;
    };
    serde_json::to_string_pretty(&result.to_json()).ok()
}

#[derive(Debug, uniffi::Error)]
pub enum SigningError {
    FailedToSign,
    InvalidSecret,
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!("{self:?}"))
    }
}

impl std::error::Error for SigningError {}

/// A signer callback owned by this dynamic library.
#[uniffi::export(with_foreign)]
pub trait SignatureCreator: Send + Sync {
    fn alg(&self) -> String;
    fn sign(&self, bytes: Vec<u8>) -> Result<Vec<u8>, SigningError>;
}

#[cfg(target_arch = "arm")]
#[used]
static _KEEP_EH_FRAME_STUBS: [unsafe extern "C" fn(); 2] = [
    kapun_util_rust::__register_frame,
    kapun_util_rust::__deregister_frame,
];

uniffi::setup_scaffolding!();
