use log::{info, warn, error};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const BUFFER_SIZE: usize = 1024;

// DHCP Message Types
const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER: u8 = 2;
const DHCP_REQUEST: u8 = 3;
const DHCP_ACK: u8 = 5;

// DHCP Options
const OPTION_SUBNET_MASK: u8 = 1;
const OPTION_ROUTER: u8 = 3;
const OPTION_DNS: u8 = 6;
const OPTION_REQUESTED_IP: u8 = 50;
const OPTION_LEASE_TIME: u8 = 51;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_SERVER_ID: u8 = 54;
const OPTION_END: u8 = 255;

#[derive(Debug, Clone)]
struct DHCPLease {
    ip: Ipv4Addr,
    mac: [u8; 6],
    expires: u64,
}

struct DHCPServer {
    server_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    router: Ipv4Addr,
    dns: Ipv4Addr,
    pool_start: Ipv4Addr,
    pool_end: Ipv4Addr,
    lease_time: u32,
    leases: Arc<Mutex<HashMap<Ipv4Addr, DHCPLease>>>,
}

impl DHCPServer {
    fn new(
        server_ip: Ipv4Addr,
        subnet_mask: Ipv4Addr,
        router: Ipv4Addr,
        dns: Ipv4Addr,
        pool_start: Ipv4Addr,
        pool_end: Ipv4Addr,
    ) -> Self {
        DHCPServer {
            server_ip,
            subnet_mask,
            router,
            dns,
            pool_start,
            pool_end,
            lease_time: 86400, // 24 hours
            leases: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn get_available_ip(&self, client_mac: &[u8; 6]) -> Option<Ipv4Addr> {
        let mut leases = self.leases.lock().unwrap();
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Clean expired leases
        leases.retain(|_, lease| lease.expires > current_time);

        // Check if client already has a lease
        for (ip, lease) in leases.iter() {
            if lease.mac == *client_mac {
                return Some(*ip);
            }
        }

        // Find available IP in pool
        let start = u32::from(self.pool_start);
        let end = u32::from(self.pool_end);

        for ip_int in start..=end {
            let ip = Ipv4Addr::from(ip_int);
            if !leases.contains_key(&ip) {
                return Some(ip);
            }
        }

        None
    }

    fn allocate_ip(&self, ip: Ipv4Addr, mac: [u8; 6]) {
        let mut leases = self.leases.lock().unwrap();
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + self.lease_time as u64;

        leases.insert(ip, DHCPLease { ip, mac, expires });
        info!("Allocated IP {} to MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
              ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    fn build_dhcp_packet(
        &self,
        xid: u32,
        client_mac: &[u8; 6],
        offered_ip: Ipv4Addr,
        msg_type: u8,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 300];

        // Message Type (BOOTREPLY)
        packet[0] = 2;
        // Hardware Type (Ethernet)
        packet[1] = 1;
        // Hardware Address Length
        packet[2] = 6;
        // Hops
        packet[3] = 0;

        // Transaction ID
        packet[4..8].copy_from_slice(&xid.to_be_bytes());

        // Seconds, Flags
        packet[8..12].fill(0);

        // Client IP (ciaddr)
        packet[12..16].fill(0);

        // Your IP (yiaddr) - offered IP
        packet[16..20].copy_from_slice(&offered_ip.octets());

        // Server IP (siaddr)
        packet[20..24].copy_from_slice(&self.server_ip.octets());

        // Gateway IP (giaddr)
        packet[24..28].fill(0);

        // Client MAC address (chaddr)
        packet[28..34].copy_from_slice(client_mac);

        // DHCP Magic Cookie
        packet[236..240].copy_from_slice(&[99, 130, 83, 99]);

        // Options
        let mut offset = 240;

        // DHCP Message Type
        packet[offset] = OPTION_MESSAGE_TYPE;
        packet[offset + 1] = 1;
        packet[offset + 2] = msg_type;
        offset += 3;

        // Server Identifier
        packet[offset] = OPTION_SERVER_ID;
        packet[offset + 1] = 4;
        packet[offset + 2..offset + 6].copy_from_slice(&self.server_ip.octets());
        offset += 6;

        // Lease Time
        packet[offset] = OPTION_LEASE_TIME;
        packet[offset + 1] = 4;
        packet[offset + 2..offset + 6].copy_from_slice(&self.lease_time.to_be_bytes());
        offset += 6;

        // Subnet Mask
        packet[offset] = OPTION_SUBNET_MASK;
        packet[offset + 1] = 4;
        packet[offset + 2..offset + 6].copy_from_slice(&self.subnet_mask.octets());
        offset += 6;

        // Router
        packet[offset] = OPTION_ROUTER;
        packet[offset + 1] = 4;
        packet[offset + 2..offset + 6].copy_from_slice(&self.router.octets());
        offset += 6;

        // DNS
        packet[offset] = OPTION_DNS;
        packet[offset + 1] = 4;
        packet[offset + 2..offset + 6].copy_from_slice(&self.dns.octets());
        offset += 6;

        // End Option
        packet[offset] = OPTION_END;

        packet
    }

    fn parse_dhcp_message_type(&self, packet: &[u8]) -> Option<u8> {
        if packet.len() < 240 {
            return None;
        }

        // Check magic cookie
        if &packet[236..240] != &[99, 130, 83, 99] {
            return None;
        }

        // Parse options
        let mut offset = 240;
        while offset < packet.len() && packet[offset] != OPTION_END {
            if packet[offset] == 0 {
                offset += 1;
                continue;
            }

            if offset + 1 >= packet.len() {
                break;
            }

            let option_type = packet[offset];
            let option_len = packet[offset + 1] as usize;

            if offset + 2 + option_len > packet.len() {
                break;
            }

            if option_type == OPTION_MESSAGE_TYPE && option_len == 1 {
                return Some(packet[offset + 2]);
            }

            offset += 2 + option_len;
        }

        None
    }

    fn handle_packet(&self, packet: &[u8], socket: &Socket) -> std::io::Result<()> {
        if packet.len() < 240 {
            warn!("Packet too short");
            return Ok(());
        }

        let msg_type = match self.parse_dhcp_message_type(packet) {
            Some(t) => t,
            None => {
                warn!("Failed to parse DHCP message type");
                return Ok(());
            }
        };

        // Extract transaction ID
        let xid = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);

        // Extract client MAC
        let mut client_mac = [0u8; 6];
        client_mac.copy_from_slice(&packet[28..34]);

        match msg_type {
            DHCP_DISCOVER => {
                info!("Received DHCP DISCOVER from {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                      client_mac[0], client_mac[1], client_mac[2], client_mac[3], client_mac[4], client_mac[5]);

                if let Some(offered_ip) = self.get_available_ip(&client_mac) {
                    let response = self.build_dhcp_packet(xid, &client_mac, offered_ip, DHCP_OFFER);
                    let broadcast_addr = SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(255, 255, 255, 255),
                        DHCP_CLIENT_PORT,
                    ));

                    socket.send_to(&response, &broadcast_addr.into())?;
                    info!("Sent DHCP OFFER with IP {}", offered_ip);
                } else {
                    warn!("No available IPs in pool");
                }
            }
            DHCP_REQUEST => {
                info!("Received DHCP REQUEST from {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                      client_mac[0], client_mac[1], client_mac[2], client_mac[3], client_mac[4], client_mac[5]);

                if let Some(requested_ip) = self.get_available_ip(&client_mac) {
                    self.allocate_ip(requested_ip, client_mac);
                    let response = self.build_dhcp_packet(xid, &client_mac, requested_ip, DHCP_ACK);
                    let broadcast_addr = SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(255, 255, 255, 255),
                        DHCP_CLIENT_PORT,
                    ));

                    socket.send_to(&response, &broadcast_addr.into())?;
                    info!("Sent DHCP ACK with IP {}", requested_ip);
                }
            }
            _ => {
                info!("Received unhandled DHCP message type: {}", msg_type);
            }
        }

        Ok(())
    }

    fn run(&self) -> std::io::Result<()> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;

        socket.set_reuse_address(true)?;
        socket.set_broadcast(true)?;

        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), DHCP_SERVER_PORT));
        socket.bind(&addr.into())?;

        info!("DHCP Server listening on port {}", DHCP_SERVER_PORT);
        info!("Server IP: {}", self.server_ip);
        info!("IP Pool: {} - {}", self.pool_start, self.pool_end);

        let mut buffer = [0u8; BUFFER_SIZE];

        loop {
            match socket.recv_from(&mut buffer) {
                Ok((size, _addr)) => {
                    if let Err(e) = self.handle_packet(&buffer[..size], &socket) {
                        error!("Error handling packet: {}", e);
                    }
                }
                Err(e) => {
                    error!("Error receiving packet: {}", e);
                }
            }
        }
    }
}

fn main() -> std::io::Result<()> {
    env_logger::init();

    info!("Starting DHCP Server...");

    let server = DHCPServer::new(
        Ipv4Addr::new(192, 168, 1, 1),      // Server IP
        Ipv4Addr::new(255, 255, 255, 0),    // Subnet mask
        Ipv4Addr::new(192, 168, 1, 1),      // Router
        Ipv4Addr::new(8, 8, 8, 8),          // DNS
        Ipv4Addr::new(192, 168, 1, 100),    // Pool start
        Ipv4Addr::new(192, 168, 1, 200),    // Pool end
    );

    server.run()
}
