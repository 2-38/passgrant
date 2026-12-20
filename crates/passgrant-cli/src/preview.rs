//! Read-only estimate of PassgrantServer.protect for one resource operation.
use super::now_unix;
use passgrant_core::{
    verify_mandate_chain, CredentialStore, MandateChain, MemoryStore, RevocationStore,
    StoredCredential, VerifiedMandateChain, VerifyMandateChainParams,
};
use serde_json::json;
use std::{fs, path::PathBuf};
use url::{Position, Url};

#[derive(clap::Args)]
#[command(
    after_help = "Exit: 0 direct, 2 step_up, 3 out_of_scope, 4 indeterminate, 5 verification_failed, 6 invalid_input. No live revocation, approval or execution check."
)]
pub struct Args {
    /// Full MandateChain JSON, including the WebAuthn root
    #[arg(long)]
    chain: PathBuf,
    /// Trusted public StoredCredential JSON (one or an array)
    #[arg(long)]
    credentials: PathBuf,
    #[arg(long)]
    rp_id: String,
    /// Allowed WebAuthn origin (repeatable)
    #[arg(long = "origin", required = true)]
    origins: Vec<String>,
    /// Locally known revoked mandate ID (repeatable)
    #[arg(long)]
    revoked: Vec<String>,
    /// Scope required by the route
    #[arg(long)]
    scope: String,
    #[arg(long)]
    method: String,
    /// Absolute HTTP(S) URL without credentials or fragment
    #[arg(long)]
    url: Url,
    /// Model a route configured with alwaysStepUp
    #[arg(long)]
    always_step_up: bool,
    /// Nonnegative amount as extracted by the route
    #[arg(long)]
    amount: Option<f64>,
    #[arg(long)]
    currency: Option<String>,
    /// Simulate at Unix seconds instead of checking the current time
    #[arg(long)]
    simulate_at: Option<i64>,
    /// Emit a single JSON object even on failure
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
enum Decision {
    Direct = 0,
    StepUp = 2,
    OutOfScope = 3,
    Indeterminate = 4,
    VerificationFailed = 5,
    InvalidInput = 6,
}

use Decision::*;

// Only static text may reach output, including on parser and verifier failures.
#[derive(Clone, Copy)]
struct Outcome(Decision, &'static str, &'static str);

impl Outcome {
    fn print(self, machine: bool, simulation: Option<i64>, revocations: bool) -> u8 {
        let Self(decision, reason, explanation) = self;
        let exit = decision as u8;
        let notice = "Local estimate only. No live revocation check. Grants no access and guarantees neither approval nor execution.";
        if machine {
            println!(
                "{}",
                json!({
                    "version": 1, "decision": decision, "reason": reason, "exitCode": exit,
                    "localOnly": true, "grantsAccess": false, "simulatedAt": simulation,
                    "revocations": if revocations { "supplied_ids_only" } else { "none_checked" },
                    "notice": notice
                })
            );
        } else {
            if let Some(ts) = simulation {
                println!("Simulation at Unix time {ts}.");
            }
            let label = match decision {
                Direct => "Direct scope",
                StepUp => "Individual approval required",
                OutOfScope => "Out of scope",
                Indeterminate => "Cannot determine",
                VerificationFailed => "Verification failed",
                InvalidInput => "Invalid input",
            };
            println!("{label} — {explanation}\n{notice}");
        }
        exit
    }
}

pub fn invalid_arguments() -> u8 {
    Outcome(
        InvalidInput,
        "invalid_arguments",
        "Check passgrant preview --help.",
    )
    .print(std::env::args_os().any(|arg| arg == "--json"), None, false)
}

impl Args {
    pub fn run(self) -> u8 {
        self.verify()
            .map_or_else(|error| error, |verified| self.evaluate(&verified))
            .print(self.json, self.simulate_at, !self.revoked.is_empty())
    }

    fn verify(&self) -> Result<VerifiedMandateChain, Outcome> {
        let url = &self.url;
        if !matches!(url.scheme(), "http" | "https")
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || self.method.is_empty()
            || !self
                .method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || self.scope.trim().is_empty()
            || self.rp_id.trim().is_empty()
            || self
                .origins
                .iter()
                .chain(&self.revoked)
                .any(|v| v.trim().is_empty())
            || self.amount.is_some_and(|n| !n.is_finite() || n < 0.0)
            || self.currency.as_ref().is_some_and(|v| v.trim().is_empty())
        {
            return Err(Outcome(
                InvalidInput,
                "invalid_arguments",
                "Check the operation and trust parameters.",
            ));
        }
        let chain: MandateChain = fs::read(&self.chain)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or(Outcome(
                InvalidInput,
                "invalid_chain",
                "Cannot read or parse the full chain.",
            ))?;
        let invalid_credentials = Outcome(
            InvalidInput,
            "invalid_credentials",
            "Supply trusted public credentials.",
        );
        // PublicJwk ignores unknown fields during deserialization, including private d.
        let raw: serde_json::Value = fs::read(&self.credentials)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or(invalid_credentials)?;
        let list = match raw {
            serde_json::Value::Array(list) if !list.is_empty() => list,
            single => vec![single],
        };
        let mut store = MemoryStore::new();
        for item in list {
            if item["publicKeyJwk"].get("d").is_some() {
                return Err(invalid_credentials);
            }
            let credential: StoredCredential =
                serde_json::from_value(item).map_err(|_| invalid_credentials)?;
            if store.get_credential(&credential.credential_id).is_some() {
                return Err(invalid_credentials);
            }
            store.save_credential(credential);
        }
        let now = self.simulate_at.unwrap_or_else(now_unix);
        let mut revoked = MemoryStore::new();
        for id in &self.revoked {
            revoked.revoke(id, now, None);
        }
        verify_mandate_chain(VerifyMandateChainParams {
            chain: &chain,
            expected_rp_id: &self.rp_id,
            expected_origins: &self.origins,
            credential_store: &mut store,
            revocation_store: &revoked,
            now,
            update_sign_count: false,
        })
        .map_err(|e| match e.code.as_str() {
            "mandate_expired" => Outcome(
                VerificationFailed,
                "mandate_expired",
                "A mandate has expired.",
            ),
            "mandate_revoked" => Outcome(
                VerificationFailed,
                "mandate_revoked",
                "A mandate is locally listed as revoked.",
            ),
            _ => Outcome(
                VerificationFailed,
                "unverified_chain",
                "Check the signed chain, credential, RP ID and origin.",
            ),
        })
    }

    fn evaluate(&self, leaf: &VerifiedMandateChain) -> Outcome {
        // Match URL.host (includes non-default port) and URL.pathname (no query).
        let host = &self.url[Position::BeforeHost..Position::AfterPort];
        let path = self.url.path();
        let c = &leaf.constraints;
        if let Some(methods) = &c.allowed_methods {
            if !methods.iter().any(|m| m.eq_ignore_ascii_case(&self.method)) {
                return Outcome(
                    OutOfScope,
                    "method_not_allowed_by_mandate",
                    "Method is outside the mandate.",
                );
            }
        }
        if let Some(hosts) = &c.allowed_hosts {
            if !hosts.iter().any(|h| h == host) {
                return Outcome(
                    OutOfScope,
                    "host_not_allowed_by_mandate",
                    "Host or port is outside the mandate.",
                );
            }
        }
        if let Some(paths) = &c.allowed_paths {
            if !paths.iter().any(|p| {
                path.strip_prefix(p).is_some_and(|rest| {
                    rest.is_empty() || p.ends_with('/') || rest.starts_with('/')
                })
            }) {
                return Outcome(
                    OutOfScope,
                    "path_not_allowed_by_mandate",
                    "Path is outside the mandate.",
                );
            }
        }
        if matches!((self.amount, c.max_amount), (Some(n), Some(limit)) if n > limit) {
            return Outcome(
                OutOfScope,
                "amount_exceeds_mandate",
                "Amount exceeds the limit.",
            );
        }
        if matches!((&self.currency, &c.currency), (Some(a), Some(b)) if a != b) {
            return Outcome(
                OutOfScope,
                "currency_mismatch",
                "Currency differs from the mandate.",
            );
        }
        let direct = leaf.scopes.contains(&self.scope);
        if !direct && !leaf.step_up_scopes.contains(&self.scope) {
            return Outcome(
                OutOfScope,
                "insufficient_scope",
                "The final mandate lacks this scope.",
            );
        }
        // A known rejection above is conclusive even when another condition is unknown.
        if c.max_amount.is_some() && self.amount.is_none() {
            return Outcome(
                Indeterminate,
                "missing_amount",
                "Supply the route's extracted amount.",
            );
        }
        if c.currency.is_some() && self.currency.is_none() {
            return Outcome(
                Indeterminate,
                "missing_currency",
                "Supply the route's extracted currency.",
            );
        }
        if c.max_requests.is_some() {
            return Outcome(
                Indeterminate,
                "request_limit",
                "Remaining request count is unknown.",
            );
        }
        if !c.extra.is_empty() {
            return Outcome(
                Indeterminate,
                "custom_constraints",
                "Custom constraints require application checks.",
            );
        }
        if self.always_step_up {
            Outcome(StepUp, "always_step_up", "The route requires approval.")
        } else if direct {
            Outcome(
                Direct,
                "direct_scope",
                "The final mandate includes this scope directly.",
            )
        } else {
            Outcome(
                StepUp,
                "step_up_scope",
                "The final mandate requires approval for this scope.",
            )
        }
    }
}
