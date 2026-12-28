//! Cuts this machine off the network, except for the server that can end it.
//!
//! Uses the Windows Filtering Platform, which Windows' own firewall is built
//! on, but leaves the firewall's settings alone. The filters outlast a restart
//! and the end of this program, so stopping the sensor does not reconnect an
//! attacker. `edr release` on the machine itself removes them, too.
//!
//! Windows applies the filters inside its kernel. Whoever has administrator
//! rights can delete them, though, so the sensor notes that this machine should
//! be isolated, looks every few seconds, and puts back what is missing.

use super::wide;
use anyhow::{bail, Context, Result};
use crate::service::Part;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

/// Names our group of filters. The filters count up from it.
const OURS: u128 = 0x7a1d_5b0e_93c4_4c55_9a5e_2f6b_70d8_0000;
const MAX_FILTERS: u128 = 64;
const NAME: &str = "PIDboss network isolation";
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP6: u8 = 58;

const OUT: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];
const IN: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];

/// What passes through this machine, such as from a virtual machine or a Linux
/// subsystem on it, never reaches the layers above.
const THROUGH: [GUID; 2] = [FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6];

/// How often the filters were found damaged and put back since the start.
static RESTORED: AtomicU64 = AtomicU64::new(0);
static CHANGED: AtomicBool = AtomicBool::new(false);

/// When a filter counts.
#[derive(Clone, Copy, PartialEq)]
enum Span {
    /// As soon as the filtering service runs, also after a restart.
    Always,
    /// From the moment Windows starts its network until that service runs.
    Boot,
}

/// The connection to the filtering platform.
struct Platform(HANDLE);

impl Drop for Platform {
    fn drop(&mut self) {
        // SAFETY: we own the handle. An unfinished change is dropped with it.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn check(status: u32, what: &str) -> Result<()> {
    if status == 0 {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(status as i32)).with_context(|| what.to_string())
}

enum Condition {
    Loopback,
    Program(Vec<u8>),
    Server(IpAddr),
    RemotePort(u16),
    LocalPort(u16),
    Protocol(u8),
}

/// How Windows names a program in its filters.
fn program(path: &Path) -> Result<Vec<u8>> {
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    // SAFETY: the text is null-terminated. The answer is copied, then freed.
    unsafe {
        check(FwpmGetAppIdFromFileName0(wide(&path.to_string_lossy()).as_ptr(), &mut blob), "naming the program")?;
        let name = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0((&raw mut blob).cast());
        Ok(name)
    }
}

impl Platform {
    fn open() -> Result<Platform> {
        let mut handle = null_mut();
        // SAFETY: plain call; the result is checked.
        let status = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT as u32, null(), null(), &mut handle) };
        check(status, "opening the Windows Filtering Platform")?;
        Ok(Platform(handle))
    }

    /// All or nothing.
    fn change(&self, work: impl FnOnce() -> Result<()>) -> Result<()> {
        // SAFETY: we own the handle.
        unsafe {
            check(FwpmTransactionBegin0(self.0, 0), "beginning the change")?;
            let result = work().and_then(|()| check(FwpmTransactionCommit0(self.0), "making the change"));
            if result.is_err() {
                FwpmTransactionAbort0(self.0);
            }
            result
        }
    }

    fn remove(&self) -> Result<()> {
        let gone = |status: u32| {
            let missing = [FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, FWP_E_NOT_FOUND];
            if missing.contains(&(status as i32)) { 0 } else { status }
        };
        // SAFETY: the names outlive the calls.
        unsafe {
            for i in 1..=MAX_FILTERS {
                check(gone(FwpmFilterDeleteByKey0(self.0, &GUID::from_u128(OURS + i))), "removing a filter")?;
            }
            check(gone(FwpmSubLayerDeleteByKey0(self.0, &GUID::from_u128(OURS))), "removing the group of filters")
        }
    }

    fn add_group(&self) -> Result<()> {
        let mut name = wide(NAME);
        let mut group = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128(OURS),
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            weight: u16::MAX,
            ..Default::default()
        };
        group.displayData.name = name.as_mut_ptr();
        // SAFETY: the structure and its text outlive the call.
        check(unsafe { FwpmSubLayerAdd0(self.0, &group, null_mut()) }, "adding the group of filters")
    }

    fn has(&self, number: u128) -> bool {
        let mut filter: *mut FWPM_FILTER0 = null_mut();
        // SAFETY: the answer is only freed.
        unsafe {
            let found = FwpmFilterGetByKey0(self.0, &GUID::from_u128(OURS + number), &mut filter) == 0;
            if found {
                FwpmFreeMemory0((&raw mut filter).cast());
            }
            found
        }
    }

    fn add(&self, number: &mut u128, layer: GUID, allow: bool, conditions: &[Condition]) -> Result<()> {
        self.add_for(Span::Always, number, layer, allow, conditions)
    }

    fn add_for(&self, span: Span, number: &mut u128, layer: GUID, allow: bool, conditions: &[Condition]) -> Result<()> {
        *number += 1;
        if *number > MAX_FILTERS {
            bail!("the server has too many addresses");
        }
        // Windows takes pointers to these, so they must stay where they are.
        let mut blobs: Vec<Box<FWP_BYTE_BLOB>> = Vec::new();
        let mut addresses: Vec<Box<FWP_BYTE_ARRAY16>> = Vec::new();
        let mut listed: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        for condition in conditions {
            let mut c = FWPM_FILTER_CONDITION0 { matchType: FWP_MATCH_EQUAL, ..Default::default() };
            let value = &mut c.conditionValue;
            match condition {
                Condition::Loopback => {
                    c.fieldKey = FWPM_CONDITION_FLAGS;
                    c.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    value.r#type = FWP_UINT32;
                    value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                }
                Condition::Program(name) => {
                    blobs.push(Box::new(FWP_BYTE_BLOB { size: name.len() as u32, data: name.as_ptr().cast_mut() }));
                    c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    value.r#type = FWP_BYTE_BLOB_TYPE;
                    value.Anonymous.byteBlob = &raw mut **blobs.last_mut().expect("just added");
                }
                Condition::Server(IpAddr::V4(ip)) => {
                    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    value.r#type = FWP_UINT32;
                    value.Anonymous.uint32 = u32::from(*ip);
                }
                Condition::Server(IpAddr::V6(ip)) => {
                    addresses.push(Box::new(FWP_BYTE_ARRAY16 { byteArray16: ip.octets() }));
                    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    value.r#type = FWP_BYTE_ARRAY16_TYPE;
                    value.Anonymous.byteArray16 = &raw mut **addresses.last_mut().expect("just added");
                }
                Condition::RemotePort(port) | Condition::LocalPort(port) => {
                    let local = matches!(condition, Condition::LocalPort(_));
                    c.fieldKey = if local { FWPM_CONDITION_IP_LOCAL_PORT } else { FWPM_CONDITION_IP_REMOTE_PORT };
                    value.r#type = FWP_UINT16;
                    value.Anonymous.uint16 = *port;
                }
                Condition::Protocol(number) => {
                    c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                    value.r#type = FWP_UINT8;
                    value.Anonymous.uint8 = *number;
                }
            }
            listed.push(c);
        }
        let mut name = wide(NAME);
        let mut filter = FWPM_FILTER0 {
            filterKey: GUID::from_u128(OURS + *number),
            layerKey: layer,
            subLayerKey: GUID::from_u128(OURS),
            // Without the second flag, another program's filter could overrule ours.
            flags: if span == Span::Boot { FWPM_FILTER_FLAG_BOOTTIME } else { FWPM_FILTER_FLAG_PERSISTENT }
                | if allow { 0 } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT },
            numFilterConditions: listed.len() as u32,
            filterCondition: listed.as_mut_ptr(),
            ..Default::default()
        };
        filter.displayData.name = name.as_mut_ptr();
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if allow { 15 } else { 0 };
        filter.action.r#type = if allow { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        // SAFETY: the filter and all it points to outlive the call.
        check(unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()) }, "adding a filter")
    }
}

/// Leaves only the connection from the sensor and its guard to the server, and what the
/// network itself needs to keep this PC's address.
pub fn isolate(server: &str) -> Result<()> {
    use Condition::*;
    let servers: Vec<SocketAddr> =
        server.to_socket_addrs().with_context(|| format!("finding the server {server}"))?.collect();
    // The guard, too, must be able to say what happens here.
    let guard = Some(Part::Guard.program()).filter(|p| p.exists());
    let ours = [Some(std::env::current_exe()?), guard].into_iter().flatten().map(|p| program(&p)).collect::<Result<Vec<_>>>()?;
    let platform = Platform::open()?;
    let mut n = 0;
    let mut lasting = 0;
    platform.change(|| {
        platform.remove()?;
        platform.add_group()?;
        for layer in THROUGH {
            platform.add(&mut n, layer, false, &[])?;
        }
        for layer in OUT.into_iter().chain(IN) {
            platform.add(&mut n, layer, false, &[])?;
            platform.add(&mut n, layer, true, &[Loopback])?;
        }
        for (i, (server_port, own_port)) in [(67, 68), (547, 546)].into_iter().enumerate() {
            let dhcp = [Protocol(UDP), RemotePort(server_port), LocalPort(own_port)];
            platform.add(&mut n, OUT[i], true, &dhcp)?;
            platform.add(&mut n, IN[i], true, &dhcp)?;
        }
        for address in &servers {
            let layer = OUT[usize::from(address.is_ipv6())];
            for this in &ours {
                let to_server = [Program(this.clone()), Protocol(TCP), Server(address.ip()), RemotePort(address.port())];
                platform.add(&mut n, layer, true, &to_server)?;
            }
        }
        // Finding neighbours is part of IPv6 itself.
        if servers.iter().any(SocketAddr::is_ipv6) {
            platform.add(&mut n, OUT[1], true, &[Protocol(ICMP6)])?;
            platform.add(&mut n, IN[1], true, &[Protocol(ICMP6)])?;
        }
        // If the way to the server is a Tailscale network, that must stay up.
        if servers.iter().any(|s| through_tailscale(s.ip())) {
            let files = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
            let daemon = Path::new(&files).join(r"Tailscale\tailscaled.exe");
            if daemon.exists() {
                let daemon = program(&daemon)?;
                for layer in OUT.into_iter().chain(IN) {
                    platform.add(&mut n, layer, true, &[Program(daemon.clone())])?;
                }
            }
        }
        lasting = n;
        for layer in OUT.into_iter().chain(IN) {
            platform.add_for(Span::Boot, &mut n, layer, false, &[])?;
            platform.add_for(Span::Boot, &mut n, layer, true, &[Loopback])?;
        }
        Ok(())
    })?;
    // Last, so that nothing is ever restored that was not in force.
    if let Err(e) = std::fs::write(note(), lasting.to_string()) {
        release().ok();
        return Err(e).context("noting that this PC is isolated");
    }
    CHANGED.store(true, Relaxed);
    Ok(())
}

/// Says that this machine should be isolated, and by how many filters.
fn note() -> PathBuf {
    super::home().join("isolated")
}

/// Puts the filters back if someone removed any. Returns whether it had to.
pub fn guard(server: &str) -> Result<bool> {
    let wanted = || std::fs::read_to_string(note()).ok().and_then(|n| n.trim().parse::<u128>().ok());
    let damaged = |count: u128| -> Result<bool> {
        let platform = Platform::open()?;
        Ok((1..=count.min(MAX_FILTERS)).any(|i| !platform.has(i)))
    };
    if !wanted().map_or(Ok(false), damaged)? {
        return Ok(false);
    }
    // Someone may be ending the isolation properly at this moment.
    std::thread::sleep(Duration::from_millis(500));
    if !wanted().map_or(Ok(false), damaged)? {
        return Ok(false);
    }
    isolate(server)?;
    RESTORED.fetch_add(1, Relaxed);
    Ok(true)
}

/// Whether this PC was isolated or reconnected since the last call. What we
/// told the server before is out of date then.
pub fn changed() -> bool {
    CHANGED.swap(false, Relaxed)
}

pub fn times_restored() -> u64 {
    RESTORED.load(Relaxed)
}

fn through_tailscale(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 64,
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Puts this machine back on the network.
pub fn release() -> Result<()> {
    match std::fs::remove_file(note()) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e).context("ending the isolation"),
        _ => {}
    }
    let platform = Platform::open()?;
    platform.change(|| platform.remove())?;
    CHANGED.store(true, Relaxed);
    Ok(())
}

/// Whether this machine is cut off by us.
pub fn is_isolated() -> bool {
    let Ok(platform) = Platform::open() else { return false };
    let mut group: *mut FWPM_SUBLAYER0 = null_mut();
    // SAFETY: the answer is only freed.
    unsafe {
        let found = FwpmSubLayerGetByKey0(platform.0, &GUID::from_u128(OURS), &mut group) == 0;
        if found {
            FwpmFreeMemory0((&raw mut group).cast());
        }
        found
    }
}
