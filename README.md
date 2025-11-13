# DHCP Server in Rust

A simple DHCP server implementation in Rust that handles basic DHCP protocol operations.

## Features

- DHCP DISCOVER/OFFER handling
- DHCP REQUEST/ACK handling
- IP address pool management
- Lease expiration tracking
- Configurable network parameters

## Configuration

The server is configured with the following default settings (in `src/main.rs`):

- **Server IP**: 192.168.1.1
- **Subnet Mask**: 255.255.255.0
- **Router**: 192.168.1.1
- **DNS**: 8.8.8.8
- **IP Pool**: 192.168.1.100 - 192.168.1.200
- **Lease Time**: 86400 seconds (24 hours)

## Building

```bash
cargo build --release
```

## Running

The DHCP server requires root/administrator privileges to bind to port 67:

```bash
sudo RUST_LOG=info cargo run --release
```

Or after building:

```bash
sudo RUST_LOG=info ./target/release/dhcp_server
```

## Testing

You can test the DHCP server using `dhclient` on Linux:

```bash
sudo dhclient -d -v <interface>
```

## Protocol Support

The server implements the following DHCP message types:
- DHCPDISCOVER (1)
- DHCPOFFER (2)
- DHCPREQUEST (3)
- DHCPACK (5)

## DHCP Options

The server sends the following options:
- Subnet Mask (Option 1)
- Router (Option 3)
- DNS Server (Option 6)
- Lease Time (Option 51)
- Message Type (Option 53)
- Server Identifier (Option 54)

## License

MIT
