use std::net::IpAddr;

pub fn classify_ip(ip_str: &str) -> String {
    let Ok(addr) = ip_str.parse::<IpAddr>() else { return "UNKNOWN".to_string(); };
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback() { "LOOPBACK".to_string() }
            else if v4.is_private() { "INTERNAL_RFC1918".to_string() }
            else if v4.is_link_local() { "LINK_LOCAL".to_string() }
            else if v4.is_multicast() { "MULTICAST".to_string() }
            else if v4.is_documentation() { "TEST_NET_SIMULATED".to_string() }
            else {
                let o = v4.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) { "CGNAT".to_string() }
                else { "PUBLIC_WAN".to_string() }
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() { "LOOPBACK".to_string() }
            else if v6.is_multicast() { "MULTICAST".to_string() }
            else {
                let seg0 = v6.segments()[0];
                if (seg0 & 0xfe00) == 0xfc00 { "INTERNAL_ULA".to_string() }
                else if (seg0 & 0xffc0) == 0xfe80 { "LINK_LOCAL".to_string() }
                else { "PUBLIC_WAN".to_string() }
            }
        }
    }
}
