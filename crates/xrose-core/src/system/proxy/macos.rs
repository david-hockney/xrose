//! Manage the proxy settings of enabled macOS network services.

use super::*;

#[derive(Clone, Copy)]
struct Kind {
    key: &'static str,
    get: &'static str,
    set: &'static str,
    state: &'static str,
}

const KINDS: [Kind; 4] = [
    Kind {
        key: "webproxy",
        get: "-getwebproxy",
        set: "-setwebproxy",
        state: "-setwebproxystate",
    },
    Kind {
        key: "securewebproxy",
        get: "-getsecurewebproxy",
        set: "-setsecurewebproxy",
        state: "-setsecurewebproxystate",
    },
    Kind {
        key: "socksproxy",
        get: "-getsocksfirewallproxy",
        set: "-setsocksfirewallproxy",
        state: "-setsocksfirewallproxystate",
    },
    Kind {
        key: "autoproxy",
        get: "-getautoproxyurl",
        set: "-setautoproxyurl",
        state: "-setautoproxystate",
    },
];

enum NetworksetupError {
    MissingService,
    Command(Error),
}

impl NetworksetupError {
    fn into_error(self, op: &str) -> Error {
        match self {
            Self::MissingService => Error::other(format!(
                "macOS 系统代理操作 {op} 失败，请检查网络服务与权限后重试"
            )),
            Self::Command(err) => err,
        }
    }
}

fn is_missing_service_output(stdout: &str, stderr: &str) -> bool {
    [stdout, stderr].into_iter().any(|text| {
        text.contains("Unable to find item in network database")
            || text.contains("is not a recognized network service")
    })
}

fn networksetup_checked(args: &[&str]) -> std::result::Result<String, NetworksetupError> {
    let output = Command::new("/usr/sbin/networksetup")
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(|e| NetworksetupError::Command(e.into()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() || stdout.lines().any(|line| line.starts_with("** Error:")) {
        if is_missing_service_output(&stdout, &stderr) {
            return Err(NetworksetupError::MissingService);
        }
        // Arguments and output can contain the original PAC URL.
        return Err(NetworksetupError::Command(Error::other(format!(
            "macOS 系统代理操作 {} 失败，请检查网络服务与权限后重试",
            args[0]
        ))));
    }
    Ok(stdout.trim().to_owned())
}

pub(super) fn capture() -> Result<BTreeMap<String, String>> {
    capture_with(networksetup_checked)
}

fn capture_with(
    mut run: impl FnMut(&[&str]) -> std::result::Result<String, NetworksetupError>,
) -> Result<BTreeMap<String, String>> {
    let services = run(&["-listallnetworkservices"])
        .map_err(|err| err.into_error("-listallnetworkservices"))?;
    let mut entries = BTreeMap::new();
    'services: for service in services
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*'))
    {
        let mut service_entries = Vec::with_capacity(KINDS.len());
        for k in KINDS {
            let raw = match run(&[k.get, service]) {
                Ok(raw) => raw,
                Err(NetworksetupError::MissingService) => continue 'services,
                Err(NetworksetupError::Command(err)) => return Err(err),
            };
            k.parse(&raw)?;
            service_entries.push((format!("{service}/{}", k.key), raw));
        }
        entries.extend(service_entries);
    }
    if entries.is_empty() {
        return Err(Error::other("未找到已启用的网络服务"));
    }
    Ok(entries)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Value {
    pub(super) enabled: bool,
    pub(super) address: Vec<String>,
}

impl Kind {
    fn parse(self, raw: &str) -> Result<Value> {
        let field = |key: &str| {
            raw.lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.trim())
        };
        let enabled = match field("Enabled") {
            Some("Yes") => true,
            Some("No") => false,
            _ => return Err(Error::other("无法读取 macOS 代理开关状态")),
        };
        let address = if self.key == "autoproxy" {
            field("URL")
                .filter(|u| !matches!(*u, "" | "(null)"))
                .into_iter()
                .map(str::to_string)
                .collect()
        } else {
            match (field("Server"), field("Port")) {
                (Some(h), Some(p))
                    if !h.is_empty() && h != "(null)" && p.parse::<u16>().is_ok_and(|p| p > 0) =>
                {
                    vec![h.to_string(), p.to_string()]
                }
                _ => vec![],
            }
        };
        if enabled && address.is_empty() {
            return Err(Error::other(
                "macOS 已启用的代理缺少有效地址，请检查网络设置",
            ));
        }
        Ok(Value { enabled, address })
    }

    fn matches(self, current: &Value, target: &Value) -> bool {
        current.enabled == target.enabled
            && (target.address.is_empty() || target.address == current.address)
    }

    /// Applies `target` to `service`. Returns `Ok(false)` when the service has
    /// been removed from the macOS network database since it was snapshotted.
    fn apply_value_with(
        self,
        service: &str,
        current: &Value,
        target: &Value,
        run: &mut impl FnMut(&[&str]) -> std::result::Result<String, NetworksetupError>,
    ) -> Result<bool> {
        if self.matches(current, target) {
            return Ok(true);
        }
        // A user may edit the service while other services are being processed.
        let latest_raw = match run(&[self.get, service]) {
            Ok(raw) => raw,
            Err(NetworksetupError::MissingService) => return Ok(false),
            Err(NetworksetupError::Command(err)) => return Err(err),
        };
        let latest = self.parse(&latest_raw)?;
        if &latest != current {
            return Ok(true);
        }
        let mut vanished = false;
        self.write(service, current, target, |args| match run(args) {
            Ok(_) => Ok(()),
            Err(NetworksetupError::MissingService) => {
                vanished = true;
                Ok(())
            }
            Err(NetworksetupError::Command(err)) => Err(err),
        })?;
        if vanished {
            return Ok(false);
        }
        let raw = match run(&[self.get, service]) {
            Ok(raw) => raw,
            Err(NetworksetupError::MissingService) => return Ok(false),
            Err(NetworksetupError::Command(err)) => return Err(err),
        };
        if !self.matches(&self.parse(&raw)?, target) {
            return Err(Error::other("macOS 未应用代理设置，请检查网络服务后重试"));
        }
        Ok(true)
    }

    fn write(
        self,
        service: &str,
        current: &Value,
        target: &Value,
        mut run: impl FnMut(&[&str]) -> Result<()>,
    ) -> Result<()> {
        let mut enabled = current.enabled;
        if !target.address.is_empty() && target.address != current.address {
            let mut args = vec![self.set, service];
            args.extend(target.address.iter().map(String::as_str));
            run(&args)?;
            // Every networksetup address setter also enables its proxy.
            enabled = true;
        }
        if enabled != target.enabled {
            run(&[
                self.state,
                service,
                if target.enabled { "on" } else { "off" },
            ])?;
        }
        Ok(())
    }
}

fn entry(key: &str) -> Result<(&str, Kind)> {
    key.rsplit_once('/')
        .and_then(|(s, k)| {
            KINDS
                .iter()
                .find(|kind| kind.key == k)
                .map(|kind| (s, *kind))
        })
        .ok_or_else(|| Error::other("系统代理快照无法识别，请检查网络设置"))
}

pub(super) fn targets(
    host: &str,
    port: u16,
    socks: Option<(&str, u16)>,
    pac: Option<&str>,
) -> BTreeMap<String, Value> {
    KINDS
        .into_iter()
        .map(|kind| {
            let address = match (kind.key, pac) {
                ("autoproxy", Some(url)) => vec![url.to_owned()],
                ("autoproxy", None) | (_, Some(_)) => vec![],
                ("socksproxy", None) => socks
                    .map(|(h, p)| vec![h.to_owned(), p.to_string()])
                    .unwrap_or_default(),
                _ => vec![host.to_owned(), port.to_string()],
            };
            (
                kind.key.to_owned(),
                Value {
                    enabled: !address.is_empty(),
                    address,
                },
            )
        })
        .collect()
}

impl Value {
    // An empty target address only changes the switch. networksetup keeps the saved address.
    fn retaining_address(mut self, current: &Self) -> Self {
        if self.address.is_empty() {
            self.address.clone_from(&current.address);
        }
        self
    }

    fn transition_to(&self, target: &Self) -> Vec<Self> {
        let mut states = vec![self.clone()];
        if !target.enabled && self.address != target.address {
            states.push(Self {
                enabled: true,
                address: target.address.clone(),
            });
        }
        if target != self {
            states.push(target.clone());
        }
        states
    }
}

fn save(snapshot: &ProxySnapshot, path: &Path) -> Result<()> {
    crate::util::atomic_write_private(path, &serde_json::to_vec(snapshot)?)
}

// Older recovery files only stored the HTTP endpoint and optional PAC URL.
fn can_restore(
    snapshot: &ProxySnapshot,
    key: &str,
    kind: Kind,
    current: &Value,
    original: &Value,
) -> bool {
    if let Some(writes) = snapshot.macos_writes.get(key) {
        return writes.contains(current);
    }
    let host = snapshot.http_host.as_str();
    let port = snapshot.http_port;
    let legacy = targets(host, port, Some((host, port)), snapshot.pac_url.as_deref());
    current == &legacy[kind.key].clone().retaining_address(original)
}

fn prepare_apply(
    snapshot: &mut ProxySnapshot,
    key: &str,
    raw: &str,
    current: &Value,
    target: &Value,
    refresh: bool,
) -> bool {
    if snapshot
        .macos_writes
        .get(key)
        .is_some_and(|writes| !writes.contains(current))
    {
        if refresh {
            return false;
        }
        // Explicitly taking control again establishes a new restore point.
        snapshot.entries.insert(key.to_owned(), raw.to_owned());
    }
    snapshot
        .macos_writes
        .insert(key.to_owned(), current.transition_to(target));
    true
}

pub(super) fn apply(
    entries: &BTreeMap<String, String>,
    snapshot: &mut ProxySnapshot,
    targets: &BTreeMap<String, Value>,
    refresh: bool,
    path: &Path,
) -> Result<()> {
    apply_with(
        entries,
        snapshot,
        targets,
        refresh,
        path,
        networksetup_checked,
    )
}

fn apply_with(
    entries: &BTreeMap<String, String>,
    snapshot: &mut ProxySnapshot,
    targets: &BTreeMap<String, Value>,
    refresh: bool,
    path: &Path,
    mut run: impl FnMut(&[&str]) -> std::result::Result<String, NetworksetupError>,
) -> Result<()> {
    let mut plan = Vec::new();
    for (key, raw) in entries {
        let (service, kind) = entry(key)?;
        let current = kind.parse(raw)?;
        let target = targets[kind.key].clone().retaining_address(&current);
        if prepare_apply(snapshot, key, raw, &current, &target, refresh) {
            plan.push((key, service, kind, current, target));
        }
    }
    // Journal all possible intermediate values before changing the first service.
    save(snapshot, path)?;
    for (key, service, kind, current, target) in plan {
        if kind.apply_value_with(service, &current, &target, &mut run)? {
            snapshot.macos_writes.insert(key.clone(), vec![target]);
        } else {
            snapshot.entries.remove(key);
            snapshot.macos_writes.remove(key);
        }
    }
    save(snapshot, path)
}

pub(super) fn restore(snapshot: ProxySnapshot, path: &Path) -> Result<()> {
    restore_with(snapshot, path, networksetup_checked)
}

fn restore_with(
    mut snapshot: ProxySnapshot,
    path: &Path,
    mut run: impl FnMut(&[&str]) -> std::result::Result<String, NetworksetupError>,
) -> Result<()> {
    let mut error = None;
    let mut plan = Vec::new();
    let mut removable = Vec::new();
    for (key, raw) in &snapshot.entries {
        let change = (|| -> Result<_> {
            let (service, kind) = entry(key)?;
            let current_raw = match run(&[kind.get, service]) {
                Ok(raw) => raw,
                Err(NetworksetupError::MissingService) => {
                    // The network service was removed or renamed after capture; nothing left to restore.
                    removable.push(key.clone());
                    return Ok(None);
                }
                Err(NetworksetupError::Command(err)) => return Err(err),
            };
            let current = kind.parse(&current_raw)?;
            let original = kind.parse(raw)?;
            if !can_restore(&snapshot, key, kind, &current, &original) {
                removable.push(key.clone());
                return Ok(None);
            }
            let target = original.retaining_address(&current);
            if current == target {
                removable.push(key.clone());
                return Ok(None);
            }
            Ok(Some((
                key.clone(),
                service.to_owned(),
                kind,
                current,
                target,
            )))
        })();
        match change {
            Ok(Some(change)) => plan.push(change),
            Ok(None) => {}
            Err(err) => error = Some(err),
        }
    }
    if !plan.is_empty() {
        for (key, _, _, current, target) in &plan {
            snapshot
                .macos_writes
                .insert(key.clone(), current.transition_to(target));
        }
        save(&snapshot, path)?;
        for (key, service, kind, current, target) in plan {
            match kind.apply_value_with(&service, &current, &target, &mut run) {
                Ok(_) => removable.push(key),
                Err(err) => error = Some(err),
            }
        }
    }
    if let Some(err) = error {
        if !removable.is_empty() {
            for key in removable {
                snapshot.entries.remove(&key);
                snapshot.macos_writes.remove(&key);
            }
            let _ = save(&snapshot, path);
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_and_restore_preserve_an_external_edit_until_explicit_enable() {
        let kind = KINDS[0];
        let key = "Fixture/webproxy";
        let before = "Enabled: No\nServer: \nPort: 0";
        let manual = "Enabled: Yes\nServer: example.invalid\nPort: 8080";
        let original = kind.parse(before).unwrap();
        let external = kind.parse(manual).unwrap();
        let local = targets("localhost", 2080, None, None)["webproxy"].clone();
        let mut snapshot = ProxySnapshot {
            backend: ProxyBackend::MacOs.label().into(),
            entries: BTreeMap::from([(key.into(), before.into())]),
            macos_writes: BTreeMap::new(),
            applied_at: 0,
            http_host: "localhost".into(),
            http_port: 2080,
            pac_url: None,
        };
        assert!(can_restore(&snapshot, key, kind, &local, &original));
        assert!(!can_restore(&snapshot, key, kind, &external, &original));
        snapshot
            .macos_writes
            .insert(key.into(), vec![local.clone()]);
        assert!(!prepare_apply(
            &mut snapshot,
            key,
            manual,
            &external,
            &local,
            true
        ));
        assert!(!can_restore(&snapshot, key, kind, &external, &original));
        assert_eq!(snapshot.entries[key], before);
        assert!(prepare_apply(
            &mut snapshot,
            key,
            manual,
            &external,
            &local,
            false
        ));
        assert_eq!(snapshot.entries[key], manual);
        assert!(can_restore(&snapshot, key, kind, &local, &external));
        // A crash after restoring a dormant address may leave its switch on.
        let disabled = Value {
            enabled: false,
            address: external.address.clone(),
        };
        assert!(local.transition_to(&disabled).contains(&external));
        let manually_disabled = Value {
            enabled: false,
            address: local.address.clone(),
        };
        assert!(!can_restore(
            &snapshot,
            key,
            kind,
            &manually_disabled,
            &external
        ));
    }

    #[test]
    fn restoring_inactive_addresses_sets_the_switch_last() {
        for kind in KINDS {
            let saved = if kind.key == "autoproxy" {
                "URL: http://example.invalid/proxy.pac\nEnabled: No"
            } else {
                "Enabled: No\nServer: example.invalid\nPort: 8080"
            };
            let target = kind.parse(saved).unwrap();
            let current = Value {
                enabled: true,
                address: vec!["localhost".into(), "7890".into()],
            };
            let mut commands = Vec::new();
            kind.write("Fixture", &current, &target, |args| {
                commands.push(args.join(" "));
                Ok(())
            })
            .unwrap();
            assert_eq!(commands.len(), 2);
            assert_eq!(commands[1], format!("{} Fixture off", kind.state));
            assert!(
                kind.write("Fixture", &target, &target, |_| panic!("unchanged"))
                    .is_ok()
            );
        }
    }

    #[test]
    fn missing_service_error_detection_matches_networksetup_messages() {
        assert!(is_missing_service_output(
            "** Error: Unable to find item in network database.",
            ""
        ));
        assert!(is_missing_service_output(
            "",
            "Fixture is not a recognized network service."
        ));
        assert!(!is_missing_service_output(
            "** Error: The parameters were not valid.",
            ""
        ));
    }

    #[test]
    fn capture_skips_transient_missing_services_and_keeps_active_ones() {
        let entries = capture_with(|args| match args {
            ["-listallnetworkservices"] => Ok(
                "An asterisk (*) denotes that a network service is disabled.\nPPPoE\n*iPhone USB\nTransient\nUSB 10/100/1000 LAN\n"
                    .into(),
            ),
            [_, "Transient"] => Err(NetworksetupError::MissingService),
            ["-getautoproxyurl", _] => Ok("URL: (null)\nEnabled: No".into()),
            [_, _] => Ok("Enabled: No\nServer: \nPort: 0".into()),
            other => panic!("unexpected networksetup args: {other:?}"),
        })
        .unwrap();
        assert!(entries.contains_key("PPPoE/webproxy"));
        assert!(entries.contains_key("USB 10/100/1000 LAN/webproxy"));
        assert!(!entries.keys().any(|k| k.starts_with("Transient/")));
        assert!(!entries.keys().any(|k| k.contains("iPhone")));
    }

    #[test]
    fn restore_skips_vanished_services_and_restores_remaining_services() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy-snapshot.json");
        let off = "Enabled: No\nServer: \nPort: 0";
        let on_local = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890";
        let local_val = KINDS[0].parse(on_local).unwrap();
        let snapshot = ProxySnapshot {
            backend: ProxyBackend::MacOs.label().into(),
            entries: BTreeMap::from([
                ("Vanished/webproxy".into(), off.into()),
                ("PPPoE/webproxy".into(), off.into()),
            ]),
            macos_writes: BTreeMap::from([
                ("Vanished/webproxy".into(), vec![local_val.clone()]),
                ("PPPoE/webproxy".into(), vec![local_val]),
            ]),
            applied_at: 0,
            http_host: "127.0.0.1".into(),
            http_port: 7890,
            pac_url: None,
        };
        let off_retaining = "Enabled: No\nServer: 127.0.0.1\nPort: 7890";
        let mut pppoe_enabled = true;
        restore_with(snapshot, &path, |args| match args {
            ["-getwebproxy", "Vanished"] => Err(NetworksetupError::MissingService),
            ["-getwebproxy", "PPPoE"] => Ok(if pppoe_enabled {
                on_local
            } else {
                off_retaining
            }
            .into()),
            ["-setwebproxystate", "PPPoE", "off"] => {
                pppoe_enabled = false;
                Ok(String::new())
            }
            other => panic!("unexpected networksetup args: {other:?}"),
        })
        .unwrap();
        assert!(!pppoe_enabled);
    }

    #[test]
    fn restore_prunes_vanished_entries_when_another_service_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy-snapshot.json");
        let off = "Enabled: No\nServer: \nPort: 0";
        let on_local = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890";
        let local_val = KINDS[0].parse(on_local).unwrap();
        let snapshot = ProxySnapshot {
            backend: ProxyBackend::MacOs.label().into(),
            entries: BTreeMap::from([
                ("Vanished/webproxy".into(), off.into()),
                ("PPPoE/webproxy".into(), off.into()),
            ]),
            macos_writes: BTreeMap::from([
                ("Vanished/webproxy".into(), vec![local_val.clone()]),
                ("PPPoE/webproxy".into(), vec![local_val]),
            ]),
            applied_at: 0,
            http_host: "127.0.0.1".into(),
            http_port: 7890,
            pac_url: None,
        };
        let err = restore_with(snapshot, &path, |args| match args {
            ["-getwebproxy", "Vanished"] => Err(NetworksetupError::MissingService),
            ["-getwebproxy", "PPPoE"] => Err(NetworksetupError::Command(Error::other(
                "permission denied",
            ))),
            other => panic!("unexpected networksetup args: {other:?}"),
        });
        assert!(err.is_err());
        let saved: ProxySnapshot = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!saved.entries.contains_key("Vanished/webproxy"));
        assert!(saved.entries.contains_key("PPPoE/webproxy"));
    }
}
