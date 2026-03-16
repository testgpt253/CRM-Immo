use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_NET_IFACES: usize = 64;
pub const MAX_SOCKETS: usize = 4096;
pub const MAX_FIREWALL_RULES: usize = 1024;
pub const MAX_PACKET_QUEUE: usize = 8192;
pub const MAX_ROUTES: usize = 2048;
pub const MAX_POLICY_ROUTES: usize = 1024;
pub const MAX_VRFS: usize = 32;
pub const MAX_DHCP_LEASES: usize = 256;
pub const MAX_DNS_RECORDS: usize = 1024;
pub const MAX_FLOWS: usize = 4096;
pub const MAX_XDP_PROGRAMS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LinkState {
    Down = 0,
    Init = 1,
    Up = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Protocol {
    Tcp = 6,
    Udp = 17,
    Icmp = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IpVersion {
    V4 = 4,
    V6 = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CongestionControl {
    Reno = 1,
    Cubic = 2,
    BbrLike = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpState {
    Closed = 0,
    SynSent = 1,
    Established = 2,
    FinWait = 3,
    TimeWait = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TlsCipherSuite {
    TlsAes128GcmSha256 = 1,
    TlsChacha20Poly1305Sha256 = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAddr(pub [u8; 6]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Addr(pub [u8; 4]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Addr(pub [u8; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetIfId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VrfId(pub u16);

#[derive(Debug, Clone, Copy)]
pub struct NetworkInterface {
    pub id: NetIfId,
    pub mac: MacAddr,
    pub mtu: u16,
    pub link: LinkState,
    pub tx_quota_pps: u32,
    pub rx_quota_pps: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Endpoint {
    pub ip_version: IpVersion,
    pub v4: Ipv4Addr,
    pub v6: Ipv6Addr,
    pub port: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Socket {
    pub id: SocketId,
    pub protocol: Protocol,
    pub bound: Endpoint,
    pub connected: Option<Endpoint>,
    pub tx_bytes_quota: u32,
    pub rx_bytes_quota: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FirewallRule {
    pub id: u32,
    pub protocol: Protocol,
    pub port: u16,
    pub allow: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct StatefulFilterRule {
    pub id: u32,
    pub protocol: Protocol,
    pub dst_port: u16,
    pub allow_new: bool,
    pub allow_established: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PacketMeta {
    pub iface: NetIfId,
    pub protocol: Protocol,
    pub bytes: u16,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct RouteEntry {
    pub vrf: VrfId,
    pub ip_version: IpVersion,
    pub prefix_len: u8,
    pub destination_v4: Ipv4Addr,
    pub destination_v6: Ipv6Addr,
    pub next_hop_v4: Ipv4Addr,
    pub next_hop_v6: Ipv6Addr,
    pub iface: NetIfId,
    pub metric: u32,
    pub weight: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct PolicyRoute {
    pub id: u32,
    pub vrf: VrfId,
    pub src_port_min: u16,
    pub src_port_max: u16,
    pub dst_port_min: u16,
    pub dst_port_max: u16,
    pub route_metric_hint: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct DhcpLease {
    pub iface: NetIfId,
    pub addr: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub lease_ticks: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct DnsRecord {
    pub name_hash: u64,
    pub ip_version: IpVersion,
    pub addr_v4: Ipv4Addr,
    pub addr_v6: Ipv6Addr,
    pub ttl_ticks: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct NtpSample {
    pub server_hash: u64,
    pub offset_ns: i64,
    pub rtt_us: u32,
    pub stratum: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct TlsBoundaryContext {
    pub socket: SocketId,
    pub cipher: TlsCipherSuite,
    pub peer_name_hash: u64,
    pub resumed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct NicOffloadCaps {
    pub csum: bool,
    pub tso: bool,
    pub gso: bool,
    pub gro: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct QueueProfile {
    pub queues: u8,
    pub rss: bool,
    pub indirection_hash: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct XdpProgram {
    pub id: u32,
    pub verifier_hash: u64,
    pub max_insns: u16,
    pub allow_redirect: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TcpControlBlock {
    pub socket: SocketId,
    pub state: TcpState,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub rtt_us: u32,
    pub retransmits: u32,
    pub sack_permitted: bool,
    pub pacing_pps: u32,
    pub cc: CongestionControl,
}

#[derive(Debug, Clone, Copy)]
struct FlowState {
    active: bool,
    protocol: Protocol,
    src_port: u16,
    dst_port: u16,
    established: bool,
}

impl FlowState {
    const EMPTY: Self = Self {
        active: false,
        protocol: Protocol::Tcp,
        src_port: 0,
        dst_port: 0,
        established: false,
    };
}

static NET_READY: AtomicBool = AtomicBool::new(false);
static NEXT_IFACE: AtomicU32 = AtomicU32::new(1);
static NEXT_SOCKET: AtomicU32 = AtomicU32::new(1);
static NEXT_VRF: AtomicU16 = AtomicU16::new(1);
static NEXT_XDP_ID: AtomicU32 = AtomicU32::new(1);
static NOW_TICK: AtomicU64 = AtomicU64::new(1);

static IFACE_COUNT: AtomicUsize = AtomicUsize::new(0);
static SOCKET_COUNT: AtomicUsize = AtomicUsize::new(0);
static RULE_COUNT: AtomicUsize = AtomicUsize::new(0);
static TX_QUEUE: AtomicUsize = AtomicUsize::new(0);
static RX_QUEUE: AtomicUsize = AtomicUsize::new(0);
static ROUTE_COUNT: AtomicUsize = AtomicUsize::new(0);
static POLICY_ROUTE_COUNT: AtomicUsize = AtomicUsize::new(0);
static VRF_COUNT: AtomicUsize = AtomicUsize::new(0);
static DHCP_COUNT: AtomicUsize = AtomicUsize::new(0);
static DNS_COUNT: AtomicUsize = AtomicUsize::new(0);
static TCP_RETRANSMITS: AtomicUsize = AtomicUsize::new(0);
static TCP_SACK_ACKS: AtomicUsize = AtomicUsize::new(0);
static TCP_PACING_EVENTS: AtomicUsize = AtomicUsize::new(0);
static ICMP_COUNT: AtomicUsize = AtomicUsize::new(0);
static ARP_COUNT: AtomicUsize = AtomicUsize::new(0);
static NDP_COUNT: AtomicUsize = AtomicUsize::new(0);
static UDP_COUNT: AtomicUsize = AtomicUsize::new(0);
static OFFLOAD_CFG_COUNT: AtomicUsize = AtomicUsize::new(0);
static RSS_CFG_COUNT: AtomicUsize = AtomicUsize::new(0);
static XDP_FASTPATH_COUNT: AtomicUsize = AtomicUsize::new(0);
static FIREWALL_STATE_HITS: AtomicUsize = AtomicUsize::new(0);
static EBPFLIKE_VERIFIED: AtomicUsize = AtomicUsize::new(0);

static mut ROUTES: [Option<RouteEntry>; MAX_ROUTES] = [None; MAX_ROUTES];
static mut POLICY_ROUTES: [Option<PolicyRoute>; MAX_POLICY_ROUTES] = [None; MAX_POLICY_ROUTES];
static mut DHCP_LEASES: [Option<DhcpLease>; MAX_DHCP_LEASES] = [None; MAX_DHCP_LEASES];
static mut DNS_CACHE: [Option<DnsRecord>; MAX_DNS_RECORDS] = [None; MAX_DNS_RECORDS];
static mut FLOWS: [FlowState; MAX_FLOWS] = [FlowState::EMPTY; MAX_FLOWS];
static mut IFACE_OFFLOADS: [NicOffloadCaps; MAX_NET_IFACES] = [NicOffloadCaps {
    csum: false,
    tso: false,
    gso: false,
    gro: false,
}; MAX_NET_IFACES];
static mut IFACE_QUEUES: [QueueProfile; MAX_NET_IFACES] = [QueueProfile {
    queues: 1,
    rss: false,
    indirection_hash: 0,
}; MAX_NET_IFACES];
static mut XDP_PROGS: [Option<XdpProgram>; MAX_XDP_PROGRAMS] = [None; MAX_XDP_PROGRAMS];

fn iface_idx(iface: NetIfId) -> KernelResult<usize> {
    let v = iface.0 as usize;
    if v == 0 || v > MAX_NET_IFACES {
        return Err(KernelError::InvalidState);
    }
    Ok(v - 1)
}

fn flow_hash(p: PacketMeta) -> usize {
    ((p.protocol as usize) << 24 | (p.src_port as usize) << 12 | p.dst_port as usize) % MAX_FLOWS
}

pub fn set_network_tick(tick: u64) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire) || tick == 0 {
        return Err(KernelError::InvalidState);
    }
    NOW_TICK.store(tick, Ordering::Release);
    Ok(())
}

pub fn init_network() -> KernelResult<()> {
    if NET_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_IFACE.store(1, Ordering::Release);
    NEXT_SOCKET.store(1, Ordering::Release);
    NEXT_VRF.store(1, Ordering::Release);
    NEXT_XDP_ID.store(1, Ordering::Release);
    NOW_TICK.store(1, Ordering::Release);

    IFACE_COUNT.store(0, Ordering::Release);
    SOCKET_COUNT.store(0, Ordering::Release);
    RULE_COUNT.store(0, Ordering::Release);
    TX_QUEUE.store(0, Ordering::Release);
    RX_QUEUE.store(0, Ordering::Release);
    ROUTE_COUNT.store(0, Ordering::Release);
    POLICY_ROUTE_COUNT.store(0, Ordering::Release);
    VRF_COUNT.store(0, Ordering::Release);
    DHCP_COUNT.store(0, Ordering::Release);
    DNS_COUNT.store(0, Ordering::Release);
    TCP_RETRANSMITS.store(0, Ordering::Release);
    TCP_SACK_ACKS.store(0, Ordering::Release);
    TCP_PACING_EVENTS.store(0, Ordering::Release);
    ICMP_COUNT.store(0, Ordering::Release);
    ARP_COUNT.store(0, Ordering::Release);
    NDP_COUNT.store(0, Ordering::Release);
    UDP_COUNT.store(0, Ordering::Release);
    OFFLOAD_CFG_COUNT.store(0, Ordering::Release);
    RSS_CFG_COUNT.store(0, Ordering::Release);
    XDP_FASTPATH_COUNT.store(0, Ordering::Release);
    FIREWALL_STATE_HITS.store(0, Ordering::Release);
    EBPFLIKE_VERIFIED.store(0, Ordering::Release);

    unsafe {
        let mut i = 0;
        while i < MAX_ROUTES {
            ROUTES[i] = None;
            i += 1;
        }
        i = 0;
        while i < MAX_POLICY_ROUTES {
            POLICY_ROUTES[i] = None;
            i += 1;
        }
        i = 0;
        while i < MAX_DHCP_LEASES {
            DHCP_LEASES[i] = None;
            i += 1;
        }
        i = 0;
        while i < MAX_DNS_RECORDS {
            DNS_CACHE[i] = None;
            i += 1;
        }
        i = 0;
        while i < MAX_FLOWS {
            FLOWS[i] = FlowState::EMPTY;
            i += 1;
        }
        i = 0;
        while i < MAX_NET_IFACES {
            IFACE_OFFLOADS[i] = NicOffloadCaps {
                csum: false,
                tso: false,
                gso: false,
                gro: false,
            };
            IFACE_QUEUES[i] = QueueProfile {
                queues: 1,
                rss: false,
                indirection_hash: 0,
            };
            i += 1;
        }
        i = 0;
        while i < MAX_XDP_PROGRAMS {
            XDP_PROGS[i] = None;
            i += 1;
        }
    }

    Ok(())
}

pub fn register_interface(mac: MacAddr, mtu: u16, tx_quota_pps: u32, rx_quota_pps: u32) -> KernelResult<NetworkInterface> {
    if !NET_READY.load(Ordering::Acquire)
        || mtu < 576
        || mtu > 9216
        || tx_quota_pps == 0
        || rx_quota_pps == 0
        || IFACE_COUNT.load(Ordering::Acquire) >= MAX_NET_IFACES
    {
        return Err(KernelError::InvalidState);
    }

    let id = NetIfId(NEXT_IFACE.fetch_add(1, Ordering::AcqRel) as u16);
    IFACE_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(NetworkInterface {
        id,
        mac,
        mtu,
        link: LinkState::Init,
        tx_quota_pps,
        rx_quota_pps,
    })
}

pub fn set_link_state(iface: &mut NetworkInterface, next: LinkState) -> KernelResult<()> {
    let valid = matches!(
        (iface.link, next),
        (LinkState::Down, LinkState::Init)
            | (LinkState::Init, LinkState::Up)
            | (LinkState::Up, LinkState::Down)
            | (LinkState::Init, LinkState::Down)
    );

    if !valid {
        return Err(KernelError::InvalidState);
    }
    iface.link = next;
    Ok(())
}

pub fn open_socket(protocol: Protocol, bound: Endpoint, tx_bytes_quota: u32, rx_bytes_quota: u32) -> KernelResult<Socket> {
    if !NET_READY.load(Ordering::Acquire)
        || bound.port == 0
        || tx_bytes_quota == 0
        || rx_bytes_quota == 0
        || SOCKET_COUNT.load(Ordering::Acquire) >= MAX_SOCKETS
    {
        return Err(KernelError::InvalidState);
    }

    let id = SocketId(NEXT_SOCKET.fetch_add(1, Ordering::AcqRel));
    SOCKET_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Socket {
        id,
        protocol,
        bound,
        connected: None,
        tx_bytes_quota,
        rx_bytes_quota,
    })
}

pub fn connect_socket(socket: &mut Socket, remote: Endpoint) -> KernelResult<()> {
    if remote.port == 0 || socket.bound.ip_version != remote.ip_version {
        return Err(KernelError::InvalidState);
    }
    socket.connected = Some(remote);
    Ok(())
}

pub fn tcp_open(socket: Socket, cc: CongestionControl, sack: bool, pacing_pps: u32) -> KernelResult<TcpControlBlock> {
    if socket.protocol != Protocol::Tcp || pacing_pps == 0 {
        return Err(KernelError::InvalidState);
    }

    Ok(TcpControlBlock {
        socket: socket.id,
        state: TcpState::SynSent,
        cwnd: 10,
        ssthresh: 64,
        rtt_us: 20_000,
        retransmits: 0,
        sack_permitted: sack,
        pacing_pps,
        cc,
    })
}

pub fn tcp_on_synack(tcb: &mut TcpControlBlock) -> KernelResult<()> {
    if tcb.state != TcpState::SynSent {
        return Err(KernelError::InvalidState);
    }
    tcb.state = TcpState::Established;
    Ok(())
}

pub fn tcp_on_ack(tcb: &mut TcpControlBlock, bytes_acked: u32, sack_blocks: u8) -> KernelResult<()> {
    if tcb.state != TcpState::Established || bytes_acked == 0 {
        return Err(KernelError::InvalidState);
    }

    let growth = match tcb.cc {
        CongestionControl::Reno => 1,
        CongestionControl::Cubic => 2,
        CongestionControl::BbrLike => 3,
    };
    tcb.cwnd = tcb.cwnd.saturating_add(growth);
    if tcb.sack_permitted && sack_blocks > 0 {
        TCP_SACK_ACKS.fetch_add(1, Ordering::AcqRel);
    }
    Ok(())
}

pub fn tcp_on_loss(tcb: &mut TcpControlBlock) -> KernelResult<()> {
    if tcb.state != TcpState::Established {
        return Err(KernelError::InvalidState);
    }

    tcb.retransmits = tcb.retransmits.saturating_add(1);
    tcb.ssthresh = (tcb.cwnd / 2).max(2);
    tcb.cwnd = 2;
    TCP_RETRANSMITS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn tcp_tick(tcb: &mut TcpControlBlock) -> KernelResult<()> {
    if tcb.state != TcpState::Established {
        return Err(KernelError::InvalidState);
    }
    let now = NOW_TICK.load(Ordering::Acquire) as u32;
    tcb.rtt_us = (tcb.rtt_us / 2).saturating_add(now % 1000 + 100);
    TCP_PACING_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn udp_send(socket: Socket, bytes: u16) -> KernelResult<()> {
    if socket.protocol != Protocol::Udp || bytes == 0 || bytes as u32 > socket.tx_bytes_quota {
        return Err(KernelError::InvalidState);
    }
    UDP_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn arp_resolve(iface: NetworkInterface, target: Ipv4Addr) -> KernelResult<MacAddr> {
    if iface.link != LinkState::Up || target.0 == [0, 0, 0, 0] {
        return Err(KernelError::InvalidState);
    }
    ARP_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(MacAddr([0x02, target.0[0], target.0[1], target.0[2], target.0[3], 0xAA]))
}

pub fn ndp_resolve(iface: NetworkInterface, target: Ipv6Addr) -> KernelResult<MacAddr> {
    if iface.link != LinkState::Up || target.0 == [0; 16] {
        return Err(KernelError::InvalidState);
    }
    NDP_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(MacAddr([0x02, target.0[12], target.0[13], target.0[14], target.0[15], 0xBB]))
}

pub fn icmp_echo(iface: NetworkInterface, bytes: u16) -> KernelResult<u16> {
    if iface.link != LinkState::Up || bytes == 0 || bytes > iface.mtu {
        return Err(KernelError::InvalidState);
    }
    ICMP_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(bytes)
}

pub fn create_vrf() -> KernelResult<VrfId> {
    if !NET_READY.load(Ordering::Acquire) || VRF_COUNT.load(Ordering::Acquire) >= MAX_VRFS {
        return Err(KernelError::InvalidState);
    }
    let id = VrfId(NEXT_VRF.fetch_add(1, Ordering::AcqRel));
    VRF_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(id)
}

pub fn add_route(route: RouteEntry) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire)
        || route.prefix_len > 128
        || ROUTE_COUNT.load(Ordering::Acquire) >= MAX_ROUTES
        || route.metric == 0
        || route.weight == 0
    {
        return Err(KernelError::InvalidState);
    }

    let idx = ROUTE_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        ROUTES[idx] = Some(route);
    }
    Ok(())
}

pub fn add_policy_route(rule: PolicyRoute) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire)
        || rule.src_port_min > rule.src_port_max
        || rule.dst_port_min > rule.dst_port_max
        || POLICY_ROUTE_COUNT.load(Ordering::Acquire) >= MAX_POLICY_ROUTES
    {
        return Err(KernelError::InvalidState);
    }

    let idx = POLICY_ROUTE_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        POLICY_ROUTES[idx] = Some(rule);
    }
    Ok(())
}

pub fn route_lookup(vrf: VrfId, packet: PacketMeta) -> KernelResult<RouteEntry> {
    let mut best: Option<RouteEntry> = None;
    unsafe {
        let mut i = 0;
        while i < ROUTE_COUNT.load(Ordering::Acquire) {
            if let Some(r) = ROUTES[i] {
                if r.vrf == vrf {
                    if best.is_none()
                        || r.prefix_len > best.expect("best").prefix_len
                        || (r.prefix_len == best.expect("best").prefix_len && r.metric < best.expect("best").metric)
                    {
                        best = Some(r);
                    }
                }
            }
            i += 1;
        }

        let mut j = 0;
        while j < POLICY_ROUTE_COUNT.load(Ordering::Acquire) {
            if let Some(pr) = POLICY_ROUTES[j] {
                if pr.vrf == vrf
                    && packet.src_port >= pr.src_port_min
                    && packet.src_port <= pr.src_port_max
                    && packet.dst_port >= pr.dst_port_min
                    && packet.dst_port <= pr.dst_port_max
                {
                    let mut k = 0;
                    while k < ROUTE_COUNT.load(Ordering::Acquire) {
                        if let Some(r) = ROUTES[k] {
                            if r.vrf == vrf && r.metric <= pr.route_metric_hint {
                                return Ok(r);
                            }
                        }
                        k += 1;
                    }
                }
            }
            j += 1;
        }
    }

    best.ok_or(KernelError::InvalidState)
}

pub fn dhcp_request(iface: NetworkInterface, lease_ticks: u32) -> KernelResult<DhcpLease> {
    if iface.link != LinkState::Up || lease_ticks == 0 || DHCP_COUNT.load(Ordering::Acquire) >= MAX_DHCP_LEASES {
        return Err(KernelError::InvalidState);
    }

    let lease = DhcpLease {
        iface: iface.id,
        addr: Ipv4Addr([10, 1, (iface.id.0 & 0xFF) as u8, 10]),
        gateway: Ipv4Addr([10, 1, (iface.id.0 & 0xFF) as u8, 1]),
        dns: Ipv4Addr([1, 1, 1, 1]),
        lease_ticks,
    };

    let idx = DHCP_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        DHCP_LEASES[idx] = Some(lease);
    }
    Ok(lease)
}

pub fn dns_resolve(name_hash: u64, ip_version: IpVersion) -> KernelResult<DnsRecord> {
    if !NET_READY.load(Ordering::Acquire) || name_hash == 0 {
        return Err(KernelError::InvalidState);
    }

    let mut i = 0;
    unsafe {
        while i < DNS_COUNT.load(Ordering::Acquire) {
            if let Some(r) = DNS_CACHE[i] {
                if r.name_hash == name_hash && r.ip_version == ip_version {
                    return Ok(r);
                }
            }
            i += 1;
        }
    }

    if DNS_COUNT.load(Ordering::Acquire) >= MAX_DNS_RECORDS {
        return Err(KernelError::OutOfMemory);
    }

    let rec = DnsRecord {
        name_hash,
        ip_version,
        addr_v4: Ipv4Addr([93, 184, 216, 34]),
        addr_v6: Ipv6Addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ttl_ticks: 600,
    };

    let idx = DNS_COUNT.fetch_add(1, Ordering::AcqRel);
    unsafe {
        DNS_CACHE[idx] = Some(rec);
    }
    Ok(rec)
}

pub fn ntp_sync(server_hash: u64) -> KernelResult<NtpSample> {
    if !NET_READY.load(Ordering::Acquire) || server_hash == 0 {
        return Err(KernelError::InvalidState);
    }
    Ok(NtpSample {
        server_hash,
        offset_ns: 125_000,
        rtt_us: 950,
        stratum: 2,
    })
}

pub fn tls_boundary_handshake(socket: Socket, peer_name_hash: u64, cipher: TlsCipherSuite) -> KernelResult<TlsBoundaryContext> {
    if !NET_READY.load(Ordering::Acquire) || socket.connected.is_none() || peer_name_hash == 0 {
        return Err(KernelError::InvalidState);
    }
    Ok(TlsBoundaryContext {
        socket: socket.id,
        cipher,
        peer_name_hash,
        resumed: false,
    })
}

pub fn configure_offloads(iface: NetIfId, caps: NicOffloadCaps) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }
    let idx = iface_idx(iface)?;
    unsafe {
        IFACE_OFFLOADS[idx] = caps;
    }
    OFFLOAD_CFG_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn configure_rss_queues(iface: NetIfId, profile: QueueProfile) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire) || profile.queues == 0 || profile.queues > 64 {
        return Err(KernelError::InvalidState);
    }
    let idx = iface_idx(iface)?;
    unsafe {
        IFACE_QUEUES[idx] = profile;
    }
    RSS_CFG_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn attach_xdp_program(iface: NetIfId, prog: XdpProgram) -> KernelResult<u32> {
    if !NET_READY.load(Ordering::Acquire) || prog.max_insns == 0 || prog.max_insns > 4096 || prog.verifier_hash == 0 {
        return Err(KernelError::InvalidState);
    }
    let _ = iface_idx(iface)?;
    if XDP_FASTPATH_COUNT.load(Ordering::Acquire) >= MAX_XDP_PROGRAMS {
        return Err(KernelError::OutOfMemory);
    }

    let id = NEXT_XDP_ID.fetch_add(1, Ordering::AcqRel);
    let slot = (id as usize) % MAX_XDP_PROGRAMS;
    unsafe {
        XDP_PROGS[slot] = Some(XdpProgram { id, ..prog });
    }
    EBPFLIKE_VERIFIED.fetch_add(1, Ordering::AcqRel);
    Ok(id)
}

pub fn xdp_fast_path(iface: NetIfId, packet: PacketMeta, xdp_id: u32) -> KernelResult<bool> {
    let idx = iface_idx(iface)?;
    let _queue = unsafe { IFACE_QUEUES[idx] };
    let slot = (xdp_id as usize) % MAX_XDP_PROGRAMS;
    let prog = unsafe { XDP_PROGS[slot] };
    if prog.is_none() || packet.iface != iface {
        return Err(KernelError::InvalidState);
    }

    XDP_FASTPATH_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(packet.bytes <= 256)
}

pub fn add_firewall_rule(rule: FirewallRule) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire)
        || rule.port == 0
        || RULE_COUNT.load(Ordering::Acquire) >= MAX_FIREWALL_RULES
    {
        return Err(KernelError::InvalidState);
    }

    RULE_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn eval_firewall(rule: FirewallRule, packet: PacketMeta) -> bool {
    rule.protocol == packet.protocol && (rule.port == packet.dst_port || rule.port == packet.src_port) && rule.allow
}

pub fn eval_stateful_firewall(rule: StatefulFilterRule, packet: PacketMeta) -> bool {
    if rule.protocol != packet.protocol || rule.dst_port != packet.dst_port {
        return false;
    }

    let idx = flow_hash(packet);
    unsafe {
        let mut flow = FLOWS[idx];
        if flow.active
            && flow.protocol == packet.protocol
            && flow.src_port == packet.src_port
            && flow.dst_port == packet.dst_port
        {
            if flow.established && rule.allow_established {
                FIREWALL_STATE_HITS.fetch_add(1, Ordering::AcqRel);
                return true;
            }
            return false;
        }

        if rule.allow_new {
            flow = FlowState {
                active: true,
                protocol: packet.protocol,
                src_port: packet.src_port,
                dst_port: packet.dst_port,
                established: true,
            };
            FLOWS[idx] = flow;
            return true;
        }
    }

    false
}

pub fn enqueue_tx(iface: NetworkInterface, packet: PacketMeta) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire)
        || iface.link != LinkState::Up
        || packet.iface != iface.id
        || packet.bytes as u32 > iface.tx_quota_pps
        || TX_QUEUE.load(Ordering::Acquire) >= MAX_PACKET_QUEUE
    {
        return Err(KernelError::InvalidState);
    }

    TX_QUEUE.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn enqueue_rx(iface: NetworkInterface, packet: PacketMeta) -> KernelResult<()> {
    if !NET_READY.load(Ordering::Acquire)
        || iface.link != LinkState::Up
        || packet.iface != iface.id
        || packet.bytes as u32 > iface.rx_quota_pps
        || RX_QUEUE.load(Ordering::Acquire) >= MAX_PACKET_QUEUE
    {
        return Err(KernelError::InvalidState);
    }

    RX_QUEUE.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn net_stats() -> (usize, usize, usize, usize, usize) {
    (
        IFACE_COUNT.load(Ordering::Acquire),
        SOCKET_COUNT.load(Ordering::Acquire),
        RULE_COUNT.load(Ordering::Acquire),
        TX_QUEUE.load(Ordering::Acquire),
        RX_QUEUE.load(Ordering::Acquire),
    )
}

pub fn net_advanced_stats() -> (usize, usize, usize, usize, usize, usize, usize, usize, usize, usize, usize, usize) {
    (
        ROUTE_COUNT.load(Ordering::Acquire),
        POLICY_ROUTE_COUNT.load(Ordering::Acquire),
        VRF_COUNT.load(Ordering::Acquire),
        DHCP_COUNT.load(Ordering::Acquire),
        DNS_COUNT.load(Ordering::Acquire),
        TCP_RETRANSMITS.load(Ordering::Acquire),
        TCP_SACK_ACKS.load(Ordering::Acquire),
        TCP_PACING_EVENTS.load(Ordering::Acquire),
        OFFLOAD_CFG_COUNT.load(Ordering::Acquire),
        RSS_CFG_COUNT.load(Ordering::Acquire),
        XDP_FASTPATH_COUNT.load(Ordering::Acquire),
        FIREWALL_STATE_HITS.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    NET_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static NET_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn any_v4(port: u16) -> Endpoint {
        Endpoint {
            ip_version: IpVersion::V4,
            v4: Ipv4Addr([10, 0, 0, 1]),
            v6: Ipv6Addr([0; 16]),
            port,
        }
    }

    #[test]
    fn iface_socket_firewall_txrx_flow() {
        let _guard = NET_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_network().expect("init");

        let mut iface = register_interface(MacAddr([0x02, 0, 0, 0, 0, 1]), 1500, 1500, 1500).expect("iface");
        set_link_state(&mut iface, LinkState::Up).expect("up");

        let mut sock = open_socket(Protocol::Tcp, any_v4(8080), 4096, 4096).expect("sock");
        connect_socket(&mut sock, any_v4(443)).expect("connect");

        let rule = FirewallRule {
            id: 1,
            protocol: Protocol::Tcp,
            port: 443,
            allow: true,
        };
        add_firewall_rule(rule).expect("rule");

        let p = PacketMeta {
            iface: iface.id,
            protocol: Protocol::Tcp,
            bytes: 512,
            src_port: 8080,
            dst_port: 443,
        };

        assert!(eval_firewall(rule, p));
        enqueue_tx(iface, p).expect("tx");
        enqueue_rx(iface, p).expect("rx");

        let s = net_stats();
        assert_eq!(s.0, 1);
        assert_eq!(s.1, 1);
        assert_eq!(s.2, 1);
    }

    #[test]
    fn reject_invalid_mtu() {
        let _guard = NET_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_network().expect("init");

        assert!(register_interface(MacAddr([0x02, 0, 0, 0, 0, 2]), 100, 1000, 1000).is_err());
    }

    #[test]
    fn advanced_network_stack_routing_services_offload_and_stateful_filtering() {
        let _guard = NET_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_network().expect("init");

        let mut iface = register_interface(MacAddr([0x02, 0, 0, 0, 0, 3]), 1500, 10_000, 10_000).expect("iface");
        set_link_state(&mut iface, LinkState::Up).expect("up");

        let vrf = create_vrf().expect("vrf");
        add_route(RouteEntry {
            vrf,
            ip_version: IpVersion::V4,
            prefix_len: 24,
            destination_v4: Ipv4Addr([10, 0, 0, 0]),
            destination_v6: Ipv6Addr([0; 16]),
            next_hop_v4: Ipv4Addr([10, 0, 0, 254]),
            next_hop_v6: Ipv6Addr([0; 16]),
            iface: iface.id,
            metric: 10,
            weight: 1,
        })
        .expect("route");
        add_policy_route(PolicyRoute {
            id: 1,
            vrf,
            src_port_min: 1000,
            src_port_max: 9000,
            dst_port_min: 443,
            dst_port_max: 443,
            route_metric_hint: 10,
        })
        .expect("policy");

        let pkt = PacketMeta {
            iface: iface.id,
            protocol: Protocol::Tcp,
            bytes: 128,
            src_port: 2222,
            dst_port: 443,
        };
        let route = route_lookup(vrf, pkt).expect("lookup");
        assert_eq!(route.metric, 10);

        let mut tcp_sock = open_socket(Protocol::Tcp, any_v4(2000), 4096, 4096).expect("tcp-sock");
        connect_socket(&mut tcp_sock, any_v4(443)).expect("connect");
        let mut tcb = tcp_open(tcp_sock, CongestionControl::Cubic, true, 10000).expect("tcp-open");
        tcp_on_synack(&mut tcb).expect("synack");
        tcp_on_ack(&mut tcb, 1200, 2).expect("ack");
        tcp_on_loss(&mut tcb).expect("loss");
        set_network_tick(50).expect("tick");
        tcp_tick(&mut tcb).expect("tcp-tick");

        let udp_sock = open_socket(Protocol::Udp, any_v4(53000), 2048, 2048).expect("udp");
        udp_send(udp_sock, 256).expect("udp-send");

        let _arp = arp_resolve(iface, Ipv4Addr([10, 0, 0, 2])).expect("arp");
        let _ndp = ndp_resolve(iface, Ipv6Addr([0x20, 1, 0xdb, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])).expect("ndp");
        assert_eq!(icmp_echo(iface, 64).expect("icmp"), 64);

        let lease = dhcp_request(iface, 3600).expect("dhcp");
        assert_eq!(lease.lease_ticks, 3600);
        let dns = dns_resolve(0xAA55, IpVersion::V4).expect("dns");
        assert_eq!(dns.addr_v4.0, [93, 184, 216, 34]);
        let ntp = ntp_sync(0x1234).expect("ntp");
        assert_eq!(ntp.stratum, 2);
        let tls = tls_boundary_handshake(tcp_sock, 0xBEEF, TlsCipherSuite::TlsAes128GcmSha256).expect("tls");
        assert_eq!(tls.peer_name_hash, 0xBEEF);

        configure_offloads(
            iface.id,
            NicOffloadCaps {
                csum: true,
                tso: true,
                gso: true,
                gro: true,
            },
        )
        .expect("offload");
        configure_rss_queues(
            iface.id,
            QueueProfile {
                queues: 8,
                rss: true,
                indirection_hash: 0x55AA,
            },
        )
        .expect("rss");

        let xdp_id = attach_xdp_program(
            iface.id,
            XdpProgram {
                id: 0,
                verifier_hash: 0xCAFE,
                max_insns: 256,
                allow_redirect: true,
            },
        )
        .expect("xdp");
        assert!(xdp_fast_path(iface.id, pkt, xdp_id).expect("xdp-fast"));

        let s_rule = StatefulFilterRule {
            id: 11,
            protocol: Protocol::Tcp,
            dst_port: 443,
            allow_new: true,
            allow_established: true,
        };
        assert!(eval_stateful_firewall(s_rule, pkt));
        assert!(eval_stateful_firewall(s_rule, pkt));

        let adv = net_advanced_stats();
        assert!(adv.0 >= 1);
        assert!(adv.5 >= 1);
        assert!(adv.8 >= 1);
        assert!(adv.11 >= 1);
    }
}
