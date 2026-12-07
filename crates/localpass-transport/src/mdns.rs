use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use localpass_core::{is_local_endpoint, ProtocolError};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

/// Canonical mDNS service type for LocalPass (`spec/protocol.md` §1.5).
pub const MDNS_SERVICE_TYPE: &str = "_localpass._tcp.local.";

/// Discovered LocalPass phone endpoint from mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub phone_id: String,
    pub instance_name: String,
    pub hostname: String,
    pub addresses: Vec<SocketAddr>,
    pub version: Option<String>,
}

/// Validates and filters a resolved mDNS service record:
/// - requires `phone_id` and `v=1`
/// - keeps only non-routable local endpoints (`is_local_endpoint`)
/// - drops the device if no valid local addresses remain
pub fn filter_resolved_service<I>(
    phone_id: Option<&str>,
    version: Option<&str>,
    instance_name: String,
    hostname: String,
    port: u16,
    ips: I,
) -> Option<DiscoveredDevice>
where
    I: IntoIterator<Item = IpAddr>,
{
    let phone_id = phone_id?.trim();
    if phone_id.is_empty() || version != Some("1") {
        return None;
    }
    let addresses: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .filter(|addr| is_local_endpoint(*addr))
        .collect();
    if addresses.is_empty() {
        return None;
    }
    Some(DiscoveredDevice {
        phone_id: phone_id.to_string(),
        instance_name,
        hostname,
        addresses,
        version: Some("1".to_string()),
    })
}

/// Active mDNS service advertisement handle. Unregisters on `shutdown()` or `Drop`.
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
    unregistered: bool,
}

impl MdnsAdvertiser {
    /// Returns the full mDNS service name registered.
    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    /// Explicitly unregisters the service and shuts down the mDNS daemon.
    pub fn shutdown(mut self) -> Result<(), ProtocolError> {
        self.unregister_inner()?;
        Ok(())
    }

    fn unregister_inner(&mut self) -> Result<(), ProtocolError> {
        if !self.unregistered {
            self.unregistered = true;
            let _ = self.daemon.unregister(&self.fullname);
            let _ = self.daemon.shutdown();
        }
        Ok(())
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        let _ = self.unregister_inner();
    }
}

/// mDNS service advertisement and discovery helper for `_localpass._tcp.local.`.
pub struct MdnsDiscovery;

impl MdnsDiscovery {
    /// Advertises a LocalPass phone service on the local network with TXT records `v=1` and `phone_id=<uuid>`.
    pub fn advertise_phone(
        phone_id: &str,
        instance_name: &str,
        port: u16,
    ) -> Result<MdnsAdvertiser, ProtocolError> {
        let daemon = ServiceDaemon::new().map_err(|e| ProtocolError::Mdns(e.to_string()))?;
        let host_label = format!("localpass-{}.local.", phone_id.replace('-', ""));
        let mut props = HashMap::new();
        props.insert("v".to_string(), "1".to_string());
        props.insert("phone_id".to_string(), phone_id.to_string());

        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            instance_name,
            &host_label,
            "",
            port,
            Some(props),
        )
        .map_err(|e| ProtocolError::Mdns(e.to_string()))?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_string();
        daemon
            .register(service_info)
            .map_err(|e| ProtocolError::Mdns(e.to_string()))?;

        Ok(MdnsAdvertiser {
            daemon,
            fullname,
            unregistered: false,
        })
    }

    /// Browses `_localpass._tcp.local.` up to `timeout` and returns resolved devices.
    pub fn browse(timeout: Duration) -> Result<Vec<DiscoveredDevice>, ProtocolError> {
        Self::browse_filtered(None, timeout)
    }

    /// Browses `_localpass._tcp.local.` for a specific `phone_id`, returning as soon as it resolves.
    pub fn browse_for_phone(
        phone_id: &str,
        timeout: Duration,
    ) -> Result<Option<DiscoveredDevice>, ProtocolError> {
        let mut found = Self::browse_filtered(Some(phone_id), timeout)?;
        Ok(found.pop())
    }

    /// Async wrapper around `browse` using `tokio::task::spawn_blocking`.
    pub async fn browse_async(timeout: Duration) -> Result<Vec<DiscoveredDevice>, ProtocolError> {
        tokio::task::spawn_blocking(move || Self::browse(timeout))
            .await
            .map_err(|e| ProtocolError::Mdns(e.to_string()))?
    }

    /// Async wrapper around `browse_for_phone` using `tokio::task::spawn_blocking`.
    pub async fn browse_for_phone_async(
        phone_id: String,
        timeout: Duration,
    ) -> Result<Option<DiscoveredDevice>, ProtocolError> {
        tokio::task::spawn_blocking(move || Self::browse_for_phone(&phone_id, timeout))
            .await
            .map_err(|e| ProtocolError::Mdns(e.to_string()))?
    }

    fn browse_filtered(
        target_phone_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Vec<DiscoveredDevice>, ProtocolError> {
        let daemon = ServiceDaemon::new().map_err(|e| ProtocolError::Mdns(e.to_string()))?;
        let rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| ProtocolError::Mdns(e.to_string()))?;

        let deadline = Instant::now() + timeout;
        let mut devices: HashMap<String, DiscoveredDevice> = HashMap::new();

        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let Some(device) = filter_resolved_service(
                        info.get_property_val_str("phone_id"),
                        info.get_property_val_str("v"),
                        info.get_fullname().to_string(),
                        info.get_hostname().to_string(),
                        info.get_port(),
                        info.get_addresses().iter().copied(),
                    ) else {
                        continue;
                    };
                    if let Some(target) = target_phone_id {
                        if device.phone_id == target {
                            let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
                            let _ = daemon.shutdown();
                            return Ok(vec![device]);
                        }
                    }
                    devices.insert(device.phone_id.clone(), device);
                }
                Ok(_) => {}
                Err(_) => continue,
            }
        }

        let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
        let _ = daemon.shutdown();
        Ok(devices.into_values().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn filter_resolved_service_enforces_v1_and_local_endpoints() {
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let public_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        // Missing or wrong version rejected
        assert!(filter_resolved_service(
            Some("phone-1"),
            None,
            "inst".into(),
            "host.local.".into(),
            54321,
            [local_ip],
        )
        .is_none());
        assert!(filter_resolved_service(
            Some("phone-1"),
            Some("2"),
            "inst".into(),
            "host.local.".into(),
            54321,
            [local_ip],
        )
        .is_none());

        // Port 0 or public-only IP rejected
        assert!(filter_resolved_service(
            Some("phone-1"),
            Some("1"),
            "inst".into(),
            "host.local.".into(),
            0,
            [local_ip],
        )
        .is_none());
        assert!(filter_resolved_service(
            Some("phone-1"),
            Some("1"),
            "inst".into(),
            "host.local.".into(),
            54321,
            [public_ip],
        )
        .is_none());

        // Mixed IPs retain only local endpoints
        let dev = filter_resolved_service(
            Some("phone-1"),
            Some("1"),
            "inst".into(),
            "host.local.".into(),
            54321,
            [public_ip, local_ip],
        )
        .unwrap();
        assert_eq!(dev.addresses, vec![SocketAddr::new(local_ip, 54321)]);
        assert_eq!(dev.version.as_deref(), Some("1"));
    }
}
