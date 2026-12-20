//! OS Keychain & `0600` file key storage abstraction for `passgrant-cli`.
//!
//! Security properties:
//! - `#![forbid(unsafe_code)]` (inherits crate-level forbid; zero native C dependencies).
//! - Secrets never appear in command-line arguments (`ps`), stdout, logs, or error strings.
//! - All secret buffers use `Zeroizing` / `ZeroizeOnDrop`.
//! - Fail-Closed semantics: `--key-storage keychain` NEVER falls back to plaintext files.
//! - Headless resilience: `--key-storage auto` uses OS keychain when available and falls back
//!   to `0600` files with an explicit stderr mode notice when no keyring session is active.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use clap::ValueEnum;
use passgrant_core::{base64url_decode, base64url_encode, PrivateJwk, PublicJwk};
use zeroize::Zeroizing;

pub const DEFAULT_KEYCHAIN_SERVICE: &str = "passgrant";
pub const DEFAULT_KEYCHAIN_ACCOUNT: &str = "default";
const KEYCHAIN_PAYLOAD_PREFIX: &str = "pgjwk1:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyStorageMode {
    /// Use OS keychain when available; safely fall back to 0600 file on headless systems.
    Auto,
    /// Require OS keychain (macOS Keychain / Linux Secret Service); fail closed if unavailable.
    Keychain,
    /// Always use 0600 filesystem storage; reject keychain: references.
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainRef {
    pub service: String,
    pub account: String,
}

impl KeychainRef {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let rest = raw
            .strip_prefix("keychain:")
            .ok_or_else(|| "Keychain reference must start with 'keychain:'".to_string())?;
        let (service, account) = match rest.split_once('/') {
            Some((s, a)) => (s, a),
            None => (DEFAULT_KEYCHAIN_SERVICE, rest),
        };
        validate_keychain_component("service", service)?;
        validate_keychain_component("account", account)?;
        Ok(Self {
            service: service.to_string(),
            account: account.to_string(),
        })
    }

    pub fn display_uri(&self) -> String {
        format!("keychain:{}/{}", self.service, self.account)
    }

    pub fn fallback_path(&self, base_dir: &Path) -> PathBuf {
        base_dir
            .join(&self.service)
            .join(format!("{}.jwk", self.account))
    }
}

fn validate_keychain_component(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!(
            "Invalid keychain {label}: must be between 1 and 128 characters"
        ));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(format!(
            "Invalid keychain {label}: path traversal sequences are forbidden"
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':'))
    {
        return Err(format!(
            "Invalid keychain {label}: only ASCII alphanumeric and '._-@:' characters are allowed"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRef {
    Keychain(KeychainRef),
    File(PathBuf),
}

impl KeyRef {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.starts_with("keychain:") {
            Ok(Self::Keychain(KeychainRef::parse(raw)?))
        } else if raw.trim().is_empty() {
            Err("Key reference must not be empty".to_string())
        } else {
            Ok(Self::File(PathBuf::from(raw)))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStorageError {
    Unavailable(String),
    AlreadyExists(String),
    NotFound(String),
    BackendFailure(String),
}

impl std::fmt::Display for KeyStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyStorageError::Unavailable(m)
            | KeyStorageError::AlreadyExists(m)
            | KeyStorageError::NotFound(m)
            | KeyStorageError::BackendFailure(m) => f.write_str(m),
        }
    }
}

/// Abstract OS keychain backend trait.
/// Implementations MUST never expose secret bytes in logs, errors, or argv.
pub trait KeyStorage: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn store(
        &self,
        target: &KeychainRef,
        secret: &Zeroizing<String>,
        force: bool,
    ) -> Result<(), KeyStorageError>;
    fn load(&self, target: &KeychainRef) -> Result<Zeroizing<String>, KeyStorageError>;
    #[allow(dead_code)]
    fn delete(&self, target: &KeychainRef) -> Result<(), KeyStorageError>;
}

/// Encodes secret JSON as ASCII base64url with a version prefix so interactive stdin
/// commands never encounter whitespace, newlines, or quoting ambiguities.
fn encode_keychain_payload(secret: &Zeroizing<String>) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{KEYCHAIN_PAYLOAD_PREFIX}{}",
        base64url_encode(secret.as_bytes())
    ))
}

fn decode_keychain_payload(raw: Zeroizing<String>) -> Result<Zeroizing<String>, KeyStorageError> {
    let trimmed = raw.trim();
    if let Some(encoded) = trimmed.strip_prefix(KEYCHAIN_PAYLOAD_PREFIX) {
        let bytes = Zeroizing::new(base64url_decode(encoded).map_err(|_| {
            KeyStorageError::BackendFailure(
                "Stored keychain payload is corrupted (invalid base64url)".to_string(),
            )
        })?);
        let decoded = String::from_utf8(bytes.to_vec()).map_err(|_| {
            KeyStorageError::BackendFailure(
                "Stored keychain payload is corrupted (invalid UTF-8)".to_string(),
            )
        })?;
        Ok(Zeroizing::new(decoded))
    } else {
        Ok(Zeroizing::new(trimmed.to_string()))
    }
}

/// macOS Keychain backend using `/usr/bin/security` in interactive (`-i`) stdin mode
/// so secret bytes never appear in process argv (`ps`).
#[derive(Debug, Default)]
pub struct MacOsKeychainStorage;

impl MacOsKeychainStorage {
    fn exists(&self, target: &KeychainRef) -> bool {
        Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                &target.service,
                "-a",
                &target.account,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

impl KeyStorage for MacOsKeychainStorage {
    fn backend_name(&self) -> &'static str {
        "macos-keychain"
    }

    fn is_available(&self) -> bool {
        cfg!(target_os = "macos")
            && env::var_os("PASSGRANT_DISABLE_KEYCHAIN").is_none()
            && Path::new("/usr/bin/security").exists()
    }

    fn store(
        &self,
        target: &KeychainRef,
        secret: &Zeroizing<String>,
        force: bool,
    ) -> Result<(), KeyStorageError> {
        if !self.is_available() {
            return Err(KeyStorageError::Unavailable(
                "macOS Keychain (/usr/bin/security) is unavailable".to_string(),
            ));
        }
        if !force && self.exists(target) {
            return Err(KeyStorageError::AlreadyExists(format!(
                "Keychain item '{}' already exists (pass --force to overwrite)",
                target.display_uri()
            )));
        }
        let encoded = encode_keychain_payload(secret);
        let update_flag = if force { " -U" } else { "" };
        // Both service/account (strictly validated charset) and base64url payload contain
        // zero whitespace or shell metacharacters, passed over stdin (never argv).
        let cmd_line = Zeroizing::new(format!(
            "add-generic-password -s {} -a {} -w {}{}\n",
            target.service, target.account, *encoded, update_flag
        ));

        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                KeyStorageError::BackendFailure(format!("Failed spawning /usr/bin/security: {e}"))
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(cmd_line.as_bytes()).map_err(|e| {
                KeyStorageError::BackendFailure(format!(
                    "Failed writing key material to macOS Keychain stdin: {e}"
                ))
            })?;
        }
        let output = child.wait_with_output().map_err(|e| {
            KeyStorageError::BackendFailure(format!("Failed waiting for macOS Keychain: {e}"))
        })?;
        if !output.status.success() {
            return Err(KeyStorageError::BackendFailure(format!(
                "macOS Keychain rejected storing '{}'",
                target.display_uri()
            )));
        }
        Ok(())
    }

    fn load(&self, target: &KeychainRef) -> Result<Zeroizing<String>, KeyStorageError> {
        if !self.is_available() {
            return Err(KeyStorageError::Unavailable(
                "macOS Keychain (/usr/bin/security) is unavailable".to_string(),
            ));
        }
        let output = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                &target.service,
                "-a",
                &target.account,
                "-w",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| {
                KeyStorageError::BackendFailure(format!("Failed invoking /usr/bin/security: {e}"))
            })?;
        if !output.status.success() {
            return Err(KeyStorageError::NotFound(format!(
                "Keychain item '{}' not found in macOS Keychain",
                target.display_uri()
            )));
        }
        let raw_bytes = Zeroizing::new(output.stdout);
        let text = Zeroizing::new(String::from_utf8(raw_bytes.to_vec()).map_err(|_| {
            KeyStorageError::BackendFailure("macOS Keychain returned non-UTF-8 secret".to_string())
        })?);
        decode_keychain_payload(text)
    }

    fn delete(&self, target: &KeychainRef) -> Result<(), KeyStorageError> {
        if !self.is_available() {
            return Err(KeyStorageError::Unavailable(
                "macOS Keychain (/usr/bin/security) is unavailable".to_string(),
            ));
        }
        let status = Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                &target.service,
                "-a",
                &target.account,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| {
                KeyStorageError::BackendFailure(format!("Failed invoking /usr/bin/security: {e}"))
            })?;
        if !status.success() {
            return Err(KeyStorageError::NotFound(format!(
                "Keychain item '{}' not found in macOS Keychain",
                target.display_uri()
            )));
        }
        Ok(())
    }
}

/// Linux Secret Service backend (`secret-tool` / libsecret over D-Bus).
/// Passes secret bytes exclusively via stdin (never argv) and gracefully reports
/// unavailable on headless servers without a running D-Bus keyring daemon.
#[derive(Debug, Default)]
pub struct LinuxSecretServiceStorage;

impl LinuxSecretServiceStorage {
    fn has_dbus_session() -> bool {
        env::var("DBUS_SESSION_BUS_ADDRESS")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    }

    fn exists(&self, target: &KeychainRef) -> bool {
        Command::new("secret-tool")
            .args([
                "lookup",
                "application",
                "passgrant",
                "service",
                &target.service,
                "account",
                &target.account,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

impl KeyStorage for LinuxSecretServiceStorage {
    fn backend_name(&self) -> &'static str {
        "linux-secret-service"
    }

    fn is_available(&self) -> bool {
        if !cfg!(target_os = "linux")
            || env::var_os("PASSGRANT_DISABLE_KEYCHAIN").is_some()
            || !Self::has_dbus_session()
        {
            return false;
        }
        // Probe secret-tool: exit 0 (found) or exit 1 with empty stderr (not found, daemon reachable)
        // means Secret Service is usable; spawn failure or D-Bus error in stderr means unavailable.
        let Ok(output) = Command::new("secret-tool")
            .args([
                "lookup",
                "application",
                "passgrant",
                "service",
                "__passgrant_probe__",
                "account",
                "__probe__",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        else {
            return false;
        };
        if output.status.success() {
            return true;
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        stderr.trim().is_empty()
    }

    fn store(
        &self,
        target: &KeychainRef,
        secret: &Zeroizing<String>,
        force: bool,
    ) -> Result<(), KeyStorageError> {
        if !self.is_available() {
            return Err(KeyStorageError::Unavailable(
                "Linux Secret Service (secret-tool / D-Bus keyring) is unavailable".to_string(),
            ));
        }
        if !force && self.exists(target) {
            return Err(KeyStorageError::AlreadyExists(format!(
                "Keychain item '{}' already exists (pass --force to overwrite)",
                target.display_uri()
            )));
        }
        let label = format!("Passgrant Key ({}/{})", target.service, target.account);
        let encoded = encode_keychain_payload(secret);
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                &label,
                "application",
                "passgrant",
                "service",
                &target.service,
                "account",
                &target.account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                KeyStorageError::BackendFailure(format!("Failed spawning secret-tool: {e}"))
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(encoded.as_bytes()).map_err(|e| {
                KeyStorageError::BackendFailure(format!(
                    "Failed piping secret material to secret-tool: {e}"
                ))
            })?;
        }
        let output = child.wait_with_output().map_err(|e| {
            KeyStorageError::BackendFailure(format!("Failed waiting for secret-tool: {e}"))
        })?;
        if !output.status.success() {
            return Err(KeyStorageError::BackendFailure(format!(
                "Linux Secret Service rejected storing '{}'",
                target.display_uri()
            )));
        }
        Ok(())
    }

    fn load(&self, target: &KeychainRef) -> Result<Zeroizing<String>, KeyStorageError> {
        if !self.is_available() {
            return Err(KeyStorageError::Unavailable(
                "Linux Secret Service (secret-tool / D-Bus keyring) is unavailable".to_string(),
            ));
        }
        let output = Command::new("secret-tool")
            .args([
                "lookup",
                "application",
                "passgrant",
                "service",
                &target.service,
                "account",
                &target.account,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| {
                KeyStorageError::BackendFailure(format!("Failed invoking secret-tool: {e}"))
            })?;
        if !output.status.success() {
            return Err(KeyStorageError::NotFound(format!(
                "Keychain item '{}' not found in Linux Secret Service",
                target.display_uri()
            )));
        }
        let raw_bytes = Zeroizing::new(output.stdout);
        let text = Zeroizing::new(String::from_utf8(raw_bytes.to_vec()).map_err(|_| {
            KeyStorageError::BackendFailure(
                "Linux Secret Service returned non-UTF-8 secret".to_string(),
            )
        })?);
        decode_keychain_payload(text)
    }

    fn delete(&self, target: &KeychainRef) -> Result<(), KeyStorageError> {
        if !self.is_available() {
            return Err(KeyStorageError::Unavailable(
                "Linux Secret Service (secret-tool / D-Bus keyring) is unavailable".to_string(),
            ));
        }
        let status = Command::new("secret-tool")
            .args([
                "clear",
                "application",
                "passgrant",
                "service",
                &target.service,
                "account",
                &target.account,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| {
                KeyStorageError::BackendFailure(format!("Failed invoking secret-tool: {e}"))
            })?;
        if !status.success() {
            return Err(KeyStorageError::NotFound(format!(
                "Keychain item '{}' not found in Linux Secret Service",
                target.display_uri()
            )));
        }
        Ok(())
    }
}

/// Unavailable placeholder backend for platforms without a configured OS keychain.
#[derive(Debug, Default)]
pub struct UnavailableKeyStorage;

impl KeyStorage for UnavailableKeyStorage {
    fn backend_name(&self) -> &'static str {
        "unsupported-os-keychain"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn store(
        &self,
        _target: &KeychainRef,
        _secret: &Zeroizing<String>,
        _force: bool,
    ) -> Result<(), KeyStorageError> {
        Err(KeyStorageError::Unavailable(
            "OS keychain is not available on this platform".to_string(),
        ))
    }

    fn load(&self, _target: &KeychainRef) -> Result<Zeroizing<String>, KeyStorageError> {
        Err(KeyStorageError::Unavailable(
            "OS keychain is not available on this platform".to_string(),
        ))
    }

    fn delete(&self, _target: &KeychainRef) -> Result<(), KeyStorageError> {
        Err(KeyStorageError::Unavailable(
            "OS keychain is not available on this platform".to_string(),
        ))
    }
}

/// In-memory mock OS keychain backend for deterministic unit & integration testing.
#[cfg(test)]
pub struct MemoryKeyStorage {
    available: bool,
    items: Mutex<BTreeMap<(String, String), Zeroizing<String>>>,
}

#[cfg(test)]
impl MemoryKeyStorage {
    pub fn new(available: bool) -> Self {
        Self {
            available,
            items: Mutex::new(BTreeMap::new()),
        }
    }
}

#[cfg(test)]
impl KeyStorage for MemoryKeyStorage {
    fn backend_name(&self) -> &'static str {
        "mock-keychain"
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn store(
        &self,
        target: &KeychainRef,
        secret: &Zeroizing<String>,
        force: bool,
    ) -> Result<(), KeyStorageError> {
        if !self.available {
            return Err(KeyStorageError::Unavailable(
                "Mock OS keychain is unavailable".to_string(),
            ));
        }
        let mut map = self.items.lock().expect("lock");
        let key = (target.service.clone(), target.account.clone());
        if !force && map.contains_key(&key) {
            return Err(KeyStorageError::AlreadyExists(format!(
                "Keychain item '{}' already exists (pass --force to overwrite)",
                target.display_uri()
            )));
        }
        map.insert(key, Zeroizing::new((**secret).clone()));
        Ok(())
    }

    fn load(&self, target: &KeychainRef) -> Result<Zeroizing<String>, KeyStorageError> {
        if !self.available {
            return Err(KeyStorageError::Unavailable(
                "Mock OS keychain is unavailable".to_string(),
            ));
        }
        let map = self.items.lock().expect("lock");
        let key = (target.service.clone(), target.account.clone());
        map.get(&key)
            .map(|v| Zeroizing::new((**v).clone()))
            .ok_or_else(|| {
                KeyStorageError::NotFound(format!(
                    "Keychain item '{}' not found",
                    target.display_uri()
                ))
            })
    }

    fn delete(&self, target: &KeychainRef) -> Result<(), KeyStorageError> {
        if !self.available {
            return Err(KeyStorageError::Unavailable(
                "Mock OS keychain is unavailable".to_string(),
            ));
        }
        let mut map = self.items.lock().expect("lock");
        let key = (target.service.clone(), target.account.clone());
        map.remove(&key).map(|_| ()).ok_or_else(|| {
            KeyStorageError::NotFound(format!(
                "Keychain item '{}' not found",
                target.display_uri()
            ))
        })
    }
}

/// Keeps `Mutex` used even in non-test builds without dead-code warnings.
#[allow(dead_code)]
fn _assert_sync_mutex() -> Option<Mutex<BTreeMap<String, String>>> {
    None
}

pub fn default_os_key_storage() -> Box<dyn KeyStorage> {
    if cfg!(target_os = "macos") {
        Box::new(MacOsKeychainStorage)
    } else if cfg!(target_os = "linux") {
        Box::new(LinuxSecretServiceStorage)
    } else {
        Box::new(UnavailableKeyStorage)
    }
}

pub fn default_fallback_key_dir() -> PathBuf {
    if let Ok(override_dir) = env::var("PASSGRANT_KEY_DIR") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("passgrant").join("keys");
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".config")
                .join("passgrant")
                .join("keys");
        }
    }
    PathBuf::from(".passgrant-keys")
}

/// Writes secret bytes to disk with `0600` permissions on Unix (and `0700` on newly created fallback dirs).
pub fn write_secret_file(path: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "Refusing to overwrite existing file '{}' (pass --force to overwrite)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create parent directory: {e}"))?;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to chmod 0600 '{}': {e}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKeyOutcome {
    pub mode_label: String,
    pub location: String,
    pub used_fallback: bool,
}

/// Coordinates OS Keychain storage and `0600` file fallback according to `KeyStorageMode`.
pub struct KeyManager {
    os_storage: Box<dyn KeyStorage>,
    fallback_dir: PathBuf,
}

impl KeyManager {
    pub fn new(os_storage: Box<dyn KeyStorage>, fallback_dir: PathBuf) -> Self {
        Self {
            os_storage,
            fallback_dir,
        }
    }

    pub fn system_default() -> Self {
        Self::new(default_os_key_storage(), default_fallback_key_dir())
    }

    pub fn store_private_jwk(
        &self,
        mode: KeyStorageMode,
        target: Option<&str>,
        jwk: &PrivateJwk,
        force: bool,
    ) -> Result<StoredKeyOutcome, String> {
        let priv_json = Zeroizing::new(
            serde_json::to_string_pretty(jwk)
                .map_err(|_| "Failed to serialize private JWK".to_string())?,
        );

        match mode {
            KeyStorageMode::File => {
                let raw_target = target.unwrap_or("passgrant-agent.jwk");
                match KeyRef::parse(raw_target)? {
                    KeyRef::Keychain(_) => Err(
                        "Cannot store to a 'keychain:' reference when --key-storage=file is selected"
                            .to_string(),
                    ),
                    KeyRef::File(path) => {
                        write_secret_file(&path, priv_json.as_bytes(), force)?;
                        Ok(StoredKeyOutcome {
                            mode_label: "file (0600)".to_string(),
                            location: path.display().to_string(),
                            used_fallback: false,
                        })
                    }
                }
            }
            KeyStorageMode::Keychain => {
                let raw_target = target.unwrap_or("keychain:passgrant/default");
                let kref = match KeyRef::parse(raw_target)? {
                    KeyRef::Keychain(k) => k,
                    KeyRef::File(_) => {
                        return Err(
                            "When --key-storage=keychain is set, --out must be 'keychain:<service>/<account>' (or omitted)"
                                .to_string(),
                        );
                    }
                };
                if !self.os_storage.is_available() {
                    return Err(format!(
                        "OS keychain backend '{}' is unavailable; failing closed (refusing to write plaintext file because --key-storage=keychain was specified)",
                        self.os_storage.backend_name()
                    ));
                }
                self.os_storage
                    .store(&kref, &priv_json, force)
                    .map_err(|e| e.to_string())?;
                Ok(StoredKeyOutcome {
                    mode_label: format!("keychain ({})", self.os_storage.backend_name()),
                    location: kref.display_uri(),
                    used_fallback: false,
                })
            }
            KeyStorageMode::Auto => {
                if let Some(raw_target) = target {
                    match KeyRef::parse(raw_target)? {
                        KeyRef::File(path) => {
                            write_secret_file(&path, priv_json.as_bytes(), force)?;
                            return Ok(StoredKeyOutcome {
                                mode_label: "file (0600)".to_string(),
                                location: path.display().to_string(),
                                used_fallback: false,
                            });
                        }
                        KeyRef::Keychain(kref) => {
                            return self
                                .store_keychain_with_auto_fallback(&kref, &priv_json, force);
                        }
                    }
                }
                let default_ref = KeychainRef {
                    service: DEFAULT_KEYCHAIN_SERVICE.to_string(),
                    account: DEFAULT_KEYCHAIN_ACCOUNT.to_string(),
                };
                self.store_keychain_with_auto_fallback(&default_ref, &priv_json, force)
            }
        }
    }

    fn store_keychain_with_auto_fallback(
        &self,
        kref: &KeychainRef,
        priv_json: &Zeroizing<String>,
        force: bool,
    ) -> Result<StoredKeyOutcome, String> {
        if self.os_storage.is_available() {
            self.os_storage
                .store(kref, priv_json, force)
                .map_err(|e| e.to_string())?;
            return Ok(StoredKeyOutcome {
                mode_label: format!("keychain ({})", self.os_storage.backend_name()),
                location: kref.display_uri(),
                used_fallback: false,
            });
        }

        // Headless fallback to 0600 file inside fallback_dir
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::create_dir_all(&self.fallback_dir);
            let _ = fs::set_permissions(&self.fallback_dir, fs::Permissions::from_mode(0o700));
        }
        let fallback_path = kref.fallback_path(&self.fallback_dir);
        write_secret_file(&fallback_path, priv_json.as_bytes(), force)?;
        Ok(StoredKeyOutcome {
            mode_label: format!(
                "file (0600 fallback; OS keychain '{}' unavailable)",
                self.os_storage.backend_name()
            ),
            location: fallback_path.display().to_string(),
            used_fallback: true,
        })
    }

    pub fn load_private_jwk(
        &self,
        mode: KeyStorageMode,
        reference: &str,
    ) -> Result<PrivateJwk, String> {
        let raw = self.load_raw_secret(mode, reference)?;
        serde_json::from_str::<PrivateJwk>(&raw).map_err(|_| {
            "Invalid private JWK JSON (details redacted to protect secrets)".to_string()
        })
    }

    pub fn load_public_jwk(
        &self,
        mode: KeyStorageMode,
        reference: &str,
    ) -> Result<PublicJwk, String> {
        match KeyRef::parse(reference)? {
            KeyRef::Keychain(_) => {
                let priv_jwk = self.load_private_jwk(mode, reference)?;
                Ok(priv_jwk.to_public_jwk())
            }
            KeyRef::File(path) => {
                if mode == KeyStorageMode::Keychain {
                    return Err(
                        "Refusing file path when --key-storage=keychain is specified; pass 'keychain:<service>/<account>'"
                            .to_string(),
                    );
                }
                // Read into Zeroizing in case the file contains a PrivateJwk
                let raw = Zeroizing::new(
                    fs::read_to_string(&path)
                        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?,
                );
                serde_json::from_str::<PublicJwk>(&raw)
                    .map_err(|_| "Invalid JWK JSON (details redacted)".to_string())
            }
        }
    }

    fn load_raw_secret(
        &self,
        mode: KeyStorageMode,
        reference: &str,
    ) -> Result<Zeroizing<String>, String> {
        match KeyRef::parse(reference)? {
            KeyRef::File(path) => {
                if mode == KeyStorageMode::Keychain {
                    return Err(
                        "Refusing file path when --key-storage=keychain is specified; pass 'keychain:<service>/<account>'"
                            .to_string(),
                    );
                }
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
                Ok(Zeroizing::new(raw))
            }
            KeyRef::Keychain(kref) => {
                if mode == KeyStorageMode::File {
                    return Err(
                        "Refusing 'keychain:' reference when --key-storage=file is specified"
                            .to_string(),
                    );
                }
                if self.os_storage.is_available() {
                    return self.os_storage.load(&kref).map_err(|e| e.to_string());
                }
                if mode == KeyStorageMode::Keychain {
                    return Err(format!(
                        "OS keychain backend '{}' is unavailable; failing closed because --key-storage=keychain was specified",
                        self.os_storage.backend_name()
                    ));
                }
                // Auto mode fallback on headless environments
                let fallback_path = kref.fallback_path(&self.fallback_dir);
                let raw = fs::read_to_string(&fallback_path).map_err(|_| {
                    format!(
                        "OS keychain '{}' unavailable and fallback key file '{}' not found",
                        self.os_storage.backend_name(),
                        fallback_path.display()
                    )
                })?;
                Ok(Zeroizing::new(raw))
            }
        }
    }
}
