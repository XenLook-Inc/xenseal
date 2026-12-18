//! Experimental HAETAE (KpqC) suites, compiled in only with the
//! `kpqc-experimental` feature. Without it, [`Suite`] is an empty enum and
//! [`ExpArgs`] adds no options, so the default command line is unchanged.

#[cfg(feature = "kpqc-experimental")]
pub use xenseal::kpqc::Suite;

/// No experimental suites in this build.
#[cfg(not(feature = "kpqc-experimental"))]
#[derive(Clone, Copy, Debug)]
pub enum Suite {}

#[cfg(feature = "kpqc-experimental")]
#[derive(Clone, Copy, clap::ValueEnum)]
enum SuiteArg {
    /// ML-DSA-65 + Ed25519 (RFC 10073), the standard suite
    #[value(name = "mldsa65-ed25519")]
    MlDsa65Ed25519,
    /// EXPERIMENTAL: HAETAE mode 3 + Ed25519
    #[value(name = "haetae3-ed25519")]
    Haetae3Ed25519,
    /// EXPERIMENTAL: ML-DSA-65 + HAETAE mode 3 + Ed25519
    #[value(name = "mldsa65-haetae3-ed25519")]
    MlDsa65Haetae3Ed25519,
}

/// `--suite`, present only in experimental builds.
#[cfg(feature = "kpqc-experimental")]
#[derive(clap::Args)]
pub struct ExpArgs {
    /// Signature suite [default: mldsa65-ed25519]. The HAETAE suites are
    /// EXPERIMENTAL: not standardised, no OID, own key files
    #[arg(long, value_enum, value_name = "SUITE")]
    suite: Option<SuiteArg>,
}

#[cfg(not(feature = "kpqc-experimental"))]
#[derive(clap::Args)]
pub struct ExpArgs {}

impl ExpArgs {
    /// The experimental suite asked for, or `None` for the standard one.
    pub fn suite(&self) -> Option<Suite> {
        #[cfg(feature = "kpqc-experimental")]
        {
            match self.suite {
                None | Some(SuiteArg::MlDsa65Ed25519) => None,
                Some(SuiteArg::Haetae3Ed25519) => Some(Suite::Haetae3Ed25519),
                Some(SuiteArg::MlDsa65Haetae3Ed25519) => Some(Suite::MlDsa65Haetae3Ed25519),
            }
        }
        #[cfg(not(feature = "kpqc-experimental"))]
        {
            None
        }
    }

    /// Whether `--suite` was given at all.
    pub fn given(&self) -> bool {
        #[cfg(feature = "kpqc-experimental")]
        {
            self.suite.is_some()
        }
        #[cfg(not(feature = "kpqc-experimental"))]
        {
            false
        }
    }
}

/// Key file stem: `xenseal` for the standard suite, a suite-specific name
/// otherwise, so an experimental key never replaces the standard one.
pub fn file_stem(suite: Option<Suite>) -> &'static str {
    match suite {
        None => "xenseal",
        #[cfg(feature = "kpqc-experimental")]
        Some(Suite::Haetae3Ed25519) => "xenseal-haetae3",
        #[cfg(feature = "kpqc-experimental")]
        Some(Suite::MlDsa65Haetae3Ed25519) => "xenseal-mldsa65-haetae3",
        #[cfg(feature = "kpqc-experimental")]
        Some(_) => "xenseal-experimental",
        #[cfg(not(feature = "kpqc-experimental"))]
        Some(s) => match s {},
    }
}

/// Human-readable algorithm line for a suite.
pub fn algorithm(suite: Option<Suite>) -> String {
    match suite {
        None => "ML-DSA-65 + Ed25519 (RFC 10073)".to_string(),
        #[cfg(feature = "kpqc-experimental")]
        Some(s) => format!("{} (EXPERIMENTAL, not standardised)", s.label()),
        #[cfg(not(feature = "kpqc-experimental"))]
        Some(s) => match s {},
    }
}
