use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_ENDPOINTS: usize = 1024;
pub const MAX_CHANNEL_MSGS: usize = 2048;
pub const MAX_SHM_REGIONS: usize = 256;
pub const MAX_EVENTS: usize = 4096;
pub const MAX_WAITERS: usize = 4096;
pub const MAX_ZERO_COPY_BUFFERS: usize = 2048;
pub const TRACE_RING_SIZE: usize = 8192;
pub const MAX_ENDPOINT_QUEUE_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IpcRight {
    Send = 1,
    Receive = 2,
    ShareMemory = 3,
    Signal = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcRights(u8);

impl IpcRights {
    pub const SEND: Self = Self(1 << 0);
    pub const RECEIVE: Self = Self(1 << 1);
    pub const SHARE_MEMORY: Self = Self(1 << 2);
    pub const SIGNAL: Self = Self(1 << 3);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handle(pub u64);

#[derive(Debug, Clone, Copy)]
pub struct Endpoint {
    pub id: EndpointId,
    pub owner_pid: u32,
    pub rights: IpcRights,
    pub quota_msgs: u16,
    pub quota_bytes: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MessageHeader {
    pub src: EndpointId,
    pub dst: EndpointId,
    pub opcode: u16,
    pub len: u16,
    pub flags: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Message {
    pub header: MessageHeader,
    pub payload_hash: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SharedMemoryRegion {
    pub owner: EndpointId,
    pub guest: EndpointId,
    pub base: u64,
    pub size: u64,
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WaitKind {
    Message,
    Event,
}

#[derive(Debug, Clone, Copy)]
pub struct WaitToken {
    pub endpoint: EndpointId,
    pub kind: WaitKind,
    pub timeout_ticks: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Event {
    pub endpoint: EndpointId,
    pub code: u16,
    pub data: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QosClass {
    Background = 1,
    BestEffort = 2,
    LatencyCritical = 3,
}

#[derive(Debug, Clone, Copy)]
pub struct TraceContext {
    pub flow_id: u64,
    pub message_id: u64,
    pub parent_span: u64,
    pub hop: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct SendOptions {
    pub priority: u8,
    pub qos: QosClass,
    pub deadline_tick: u64,
    pub trace: TraceContext,
    pub transfer_handle: Option<Handle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WaitStatus {
    Pending,
    Woken,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, Copy)]
pub struct WaitRequest {
    pub endpoint: EndpointId,
    pub kind: WaitKind,
    pub timeout_ticks: u32,
    pub priority: u8,
    pub qos: QosClass,
    pub cancel_id: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ZeroCopyBuffer {
    pub handle: Handle,
    pub owner: EndpointId,
    pub base: u64,
    pub size: u64,
    pub pinned: bool,
    pub sealed: bool,
}

#[derive(Debug, Clone, Copy)]
struct MessageEnvelope {
    msg: Message,
    priority: u8,
    qos: QosClass,
    trace: TraceContext,
    transfer_handle: Option<Handle>,
}

impl MessageEnvelope {
    const EMPTY: Self = Self {
        msg: Message {
            header: MessageHeader {
                src: EndpointId(0),
                dst: EndpointId(0),
                opcode: 0,
                len: 0,
                flags: 0,
            },
            payload_hash: 0,
        },
        priority: 0,
        qos: QosClass::Background,
        trace: TraceContext {
            flow_id: 0,
            message_id: 0,
            parent_span: 0,
            hop: 0,
        },
        transfer_handle: None,
    };
}

#[derive(Debug, Clone, Copy)]
struct EndpointRecord {
    active: bool,
    owner_pid: u32,
    rights: IpcRights,
    quota_msgs: u16,
    quota_bytes: u32,
}

impl EndpointRecord {
    const EMPTY: Self = Self {
        active: false,
        owner_pid: 0,
        rights: IpcRights(0),
        quota_msgs: 0,
        quota_bytes: 0,
    };
}

#[derive(Debug, Clone, Copy)]
struct WaiterRecord {
    active: bool,
    endpoint: EndpointId,
    kind: WaitKind,
    deadline_tick: u64,
    cancel_id: u64,
    priority: u8,
    qos: QosClass,
    status: WaitStatus,
}

impl WaiterRecord {
    const EMPTY: Self = Self {
        active: false,
        endpoint: EndpointId(0),
        kind: WaitKind::Message,
        deadline_tick: 0,
        cancel_id: 0,
        priority: 0,
        qos: QosClass::Background,
        status: WaitStatus::Pending,
    };
}

#[derive(Debug, Clone, Copy)]
struct TraceEvent {
    flow_id: u64,
    message_id: u64,
    event_code: u16,
    endpoint: EndpointId,
    tick: u64,
}

impl TraceEvent {
    const EMPTY: Self = Self {
        flow_id: 0,
        message_id: 0,
        event_code: 0,
        endpoint: EndpointId(0),
        tick: 0,
    };
}

static IPC_READY: AtomicBool = AtomicBool::new(false);
static NOW_TICK: AtomicU64 = AtomicU64::new(1);

static NEXT_ENDPOINT: AtomicU32 = AtomicU32::new(1);
static NEXT_CHANNEL: AtomicU32 = AtomicU32::new(1);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

static ENDPOINT_COUNT: AtomicUsize = AtomicUsize::new(0);
static MESSAGE_COUNT: AtomicUsize = AtomicUsize::new(0);
static SHM_COUNT: AtomicUsize = AtomicUsize::new(0);
static WAIT_COUNT: AtomicUsize = AtomicUsize::new(0);
static EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);

static TRACE_COUNT: AtomicUsize = AtomicUsize::new(0);
static TRACE_DROPS: AtomicUsize = AtomicUsize::new(0);
static WAKE_COUNT: AtomicUsize = AtomicUsize::new(0);
static TIMEOUT_COUNT: AtomicUsize = AtomicUsize::new(0);
static CANCEL_COUNT: AtomicUsize = AtomicUsize::new(0);
static BACKPRESSURE_REJECTS: AtomicUsize = AtomicUsize::new(0);
static DOS_REJECTS: AtomicUsize = AtomicUsize::new(0);

static mut ENDPOINTS: [EndpointRecord; MAX_ENDPOINTS] = [EndpointRecord::EMPTY; MAX_ENDPOINTS];
static mut MESSAGE_RING: [MessageEnvelope; MAX_CHANNEL_MSGS] = [MessageEnvelope::EMPTY; MAX_CHANNEL_MSGS];
static mut WAITERS: [WaiterRecord; MAX_WAITERS] = [WaiterRecord::EMPTY; MAX_WAITERS];
static mut TRACE_RING: [TraceEvent; TRACE_RING_SIZE] = [TraceEvent::EMPTY; TRACE_RING_SIZE];
static mut ZERO_COPY: [ZeroCopyBuffer; MAX_ZERO_COPY_BUFFERS] = [ZeroCopyBuffer {
    handle: Handle(0),
    owner: EndpointId(0),
    base: 0,
    size: 0,
    pinned: false,
    sealed: false,
}; MAX_ZERO_COPY_BUFFERS];

static QUEUE_HEAD: [AtomicUsize; MAX_ENDPOINTS] = [const { AtomicUsize::new(0) }; MAX_ENDPOINTS];
static QUEUE_TAIL: [AtomicUsize; MAX_ENDPOINTS] = [const { AtomicUsize::new(0) }; MAX_ENDPOINTS];
static QUEUE_MSG_COUNT: [AtomicU16; MAX_ENDPOINTS] = [const { AtomicU16::new(0) }; MAX_ENDPOINTS];
static QUEUE_BYTES: [AtomicU32; MAX_ENDPOINTS] = [const { AtomicU32::new(0) }; MAX_ENDPOINTS];
static WAKE_SEQ: [AtomicU32; MAX_ENDPOINTS] = [const { AtomicU32::new(0) }; MAX_ENDPOINTS];
static DOS_CREDITS: [AtomicU32; MAX_ENDPOINTS] = [const { AtomicU32::new(4096) }; MAX_ENDPOINTS];
static DOS_LAST_TICK: [AtomicU64; MAX_ENDPOINTS] = [const { AtomicU64::new(1) }; MAX_ENDPOINTS];

fn endpoint_index(id: EndpointId) -> KernelResult<usize> {
    let idx = id.0 as usize;
    if idx == 0 || idx > MAX_ENDPOINTS {
        return Err(KernelError::InvalidState);
    }
    Ok(idx - 1)
}

fn qos_weight(qos: QosClass) -> u16 {
    match qos {
        QosClass::Background => 1,
        QosClass::BestEffort => 2,
        QosClass::LatencyCritical => 4,
    }
}

fn trace_event(ctx: TraceContext, endpoint: EndpointId, code: u16) {
    let idx = TRACE_COUNT.fetch_add(1, Ordering::AcqRel);
    if idx >= TRACE_RING_SIZE {
        TRACE_DROPS.fetch_add(1, Ordering::AcqRel);
        return;
    }
    unsafe {
        TRACE_RING[idx] = TraceEvent {
            flow_id: ctx.flow_id,
            message_id: ctx.message_id,
            event_code: code,
            endpoint,
            tick: NOW_TICK.load(Ordering::Acquire),
        };
    }
}

fn apply_dos_budget(receiver_idx: usize, bytes: u16) -> KernelResult<()> {
    let now = NOW_TICK.load(Ordering::Acquire);
    let last = DOS_LAST_TICK[receiver_idx].swap(now, Ordering::AcqRel);
    if now > last {
        let delta = (now - last) as u32;
        let refill = delta.saturating_mul(32);
        let cur = DOS_CREDITS[receiver_idx].load(Ordering::Acquire);
        DOS_CREDITS[receiver_idx].store(cur.saturating_add(refill).min(4096), Ordering::Release);
    }

    let cost = (bytes as u32 / 64) + 1;
    let ok = DOS_CREDITS[receiver_idx]
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| (c >= cost).then_some(c - cost));
    if ok.is_err() {
        DOS_REJECTS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::OutOfMemory);
    }
    Ok(())
}

fn wake_waiter(endpoint: EndpointId, kind: WaitKind) {
    let mut best: Option<(usize, u16)> = None;
    unsafe {
        let mut i = 0;
        while i < MAX_WAITERS {
            let w = WAITERS[i];
            if w.active && w.endpoint == endpoint && w.kind == kind && w.status == WaitStatus::Pending {
                let score = (w.priority as u16) * 8 + qos_weight(w.qos);
                if best.is_none() || score > best.expect("best").1 {
                    best = Some((i, score));
                }
            }
            i += 1;
        }

        if let Some((idx, _)) = best {
            WAITERS[idx].status = WaitStatus::Woken;
            WAKE_COUNT.fetch_add(1, Ordering::AcqRel);
            WAKE_SEQ[endpoint_index(endpoint).expect("ep")].fetch_add(1, Ordering::AcqRel);
        }
    }
}

pub fn set_ipc_tick(tick: u64) -> KernelResult<()> {
    if !IPC_READY.load(Ordering::Acquire) || tick == 0 {
        return Err(KernelError::InvalidState);
    }
    NOW_TICK.store(tick, Ordering::Release);
    Ok(())
}

pub fn init_ipc() -> KernelResult<()> {
    if IPC_READY.swap(true, Ordering::SeqCst) {
        return Err(KernelError::InvalidState);
    }

    NEXT_ENDPOINT.store(1, Ordering::Release);
    NEXT_CHANNEL.store(1, Ordering::Release);
    NEXT_HANDLE.store(1, Ordering::Release);
    ENDPOINT_COUNT.store(0, Ordering::Release);
    MESSAGE_COUNT.store(0, Ordering::Release);
    SHM_COUNT.store(0, Ordering::Release);
    WAIT_COUNT.store(0, Ordering::Release);
    EVENT_COUNT.store(0, Ordering::Release);
    TRACE_COUNT.store(0, Ordering::Release);
    TRACE_DROPS.store(0, Ordering::Release);
    WAKE_COUNT.store(0, Ordering::Release);
    TIMEOUT_COUNT.store(0, Ordering::Release);
    CANCEL_COUNT.store(0, Ordering::Release);
    BACKPRESSURE_REJECTS.store(0, Ordering::Release);
    DOS_REJECTS.store(0, Ordering::Release);
    NOW_TICK.store(1, Ordering::Release);

    let mut i = 0;
    unsafe {
        while i < MAX_ENDPOINTS {
            ENDPOINTS[i] = EndpointRecord::EMPTY;
            QUEUE_HEAD[i].store(0, Ordering::Release);
            QUEUE_TAIL[i].store(0, Ordering::Release);
            QUEUE_MSG_COUNT[i].store(0, Ordering::Release);
            QUEUE_BYTES[i].store(0, Ordering::Release);
            WAKE_SEQ[i].store(0, Ordering::Release);
            DOS_CREDITS[i].store(4096, Ordering::Release);
            DOS_LAST_TICK[i].store(1, Ordering::Release);
            i += 1;
        }

        i = 0;
        while i < MAX_CHANNEL_MSGS {
            MESSAGE_RING[i] = MessageEnvelope::EMPTY;
            i += 1;
        }

        i = 0;
        while i < MAX_WAITERS {
            WAITERS[i] = WaiterRecord::EMPTY;
            i += 1;
        }

        i = 0;
        while i < TRACE_RING_SIZE {
            TRACE_RING[i] = TraceEvent::EMPTY;
            i += 1;
        }

        i = 0;
        while i < MAX_ZERO_COPY_BUFFERS {
            ZERO_COPY[i] = ZeroCopyBuffer {
                handle: Handle(0),
                owner: EndpointId(0),
                base: 0,
                size: 0,
                pinned: false,
                sealed: false,
            };
            i += 1;
        }
    }

    Ok(())
}

pub fn create_endpoint(owner_pid: u32, rights: IpcRights, quota_msgs: u16, quota_bytes: u32) -> KernelResult<Endpoint> {
    if !IPC_READY.load(Ordering::Acquire)
        || owner_pid == 0
        || quota_msgs == 0
        || quota_bytes == 0
        || ENDPOINT_COUNT.load(Ordering::Acquire) >= MAX_ENDPOINTS
    {
        return Err(KernelError::InvalidState);
    }

    let id = EndpointId(NEXT_ENDPOINT.fetch_add(1, Ordering::AcqRel));
    let idx = endpoint_index(id)?;
    unsafe {
        ENDPOINTS[idx] = EndpointRecord {
            active: true,
            owner_pid,
            rights,
            quota_msgs,
            quota_bytes,
        };
    }
    ENDPOINT_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Endpoint {
        id,
        owner_pid,
        rights,
        quota_msgs,
        quota_bytes,
    })
}

pub fn create_channel(tx: Endpoint, rx: Endpoint) -> KernelResult<(ChannelId, Handle)> {
    if !IPC_READY.load(Ordering::Acquire)
        || !tx.rights.contains(IpcRights::SEND)
        || !rx.rights.contains(IpcRights::RECEIVE)
    {
        return Err(KernelError::InvalidState);
    }

    let ch = ChannelId(NEXT_CHANNEL.fetch_add(1, Ordering::AcqRel));
    let h = Handle(NEXT_HANDLE.fetch_add(1, Ordering::AcqRel));
    Ok((ch, h))
}

pub fn register_zero_copy(owner: Endpoint, base: u64, size: u64) -> KernelResult<ZeroCopyBuffer> {
    if !IPC_READY.load(Ordering::Acquire)
        || !owner.rights.contains(IpcRights::SHARE_MEMORY)
        || base == 0
        || size == 0
        || (base & 0xFFF) != 0
    {
        return Err(KernelError::InvalidState);
    }

    let handle = Handle(NEXT_HANDLE.fetch_add(1, Ordering::AcqRel));
    let slot = (handle.0 as usize) % MAX_ZERO_COPY_BUFFERS;
    unsafe {
        ZERO_COPY[slot] = ZeroCopyBuffer {
            handle,
            owner: owner.id,
            base,
            size,
            pinned: false,
            sealed: false,
        };
    }

    Ok(unsafe { ZERO_COPY[slot] })
}

pub fn pin_zero_copy(handle: Handle, owner: Endpoint) -> KernelResult<()> {
    let slot = (handle.0 as usize) % MAX_ZERO_COPY_BUFFERS;
    unsafe {
        let mut b = ZERO_COPY[slot];
        if b.handle != handle || b.owner != owner.id || b.sealed {
            return Err(KernelError::InvalidState);
        }
        b.pinned = true;
        ZERO_COPY[slot] = b;
    }
    Ok(())
}

pub fn seal_zero_copy(handle: Handle, owner: Endpoint) -> KernelResult<()> {
    let slot = (handle.0 as usize) % MAX_ZERO_COPY_BUFFERS;
    unsafe {
        let mut b = ZERO_COPY[slot];
        if b.handle != handle || b.owner != owner.id || !b.pinned {
            return Err(KernelError::InvalidState);
        }
        b.sealed = true;
        ZERO_COPY[slot] = b;
    }
    Ok(())
}

pub fn transfer_zero_copy_ownership(handle: Handle, from: Endpoint, to: Endpoint) -> KernelResult<()> {
    let slot = (handle.0 as usize) % MAX_ZERO_COPY_BUFFERS;
    unsafe {
        let mut b = ZERO_COPY[slot];
        if b.handle != handle || b.owner != from.id || !b.pinned || !b.sealed {
            return Err(KernelError::InvalidState);
        }
        b.owner = to.id;
        ZERO_COPY[slot] = b;
    }
    Ok(())
}

pub fn map_zero_copy_to_guest(handle: Handle, owner: Endpoint, guest: Endpoint, read_only: bool) -> KernelResult<SharedMemoryRegion> {
    let slot = (handle.0 as usize) % MAX_ZERO_COPY_BUFFERS;
    unsafe {
        let b = ZERO_COPY[slot];
        if b.handle != handle || b.owner != owner.id || !b.pinned || !b.sealed {
            return Err(KernelError::InvalidState);
        }

        SHM_COUNT.fetch_add(1, Ordering::AcqRel);
        Ok(SharedMemoryRegion {
            owner: owner.id,
            guest: guest.id,
            base: b.base,
            size: b.size,
            read_only,
        })
    }
}

pub fn send_message_advanced(
    sender: Endpoint,
    receiver: Endpoint,
    opcode: u16,
    bytes: u16,
    payload_hash: u64,
    options: SendOptions,
) -> KernelResult<Message> {
    if !IPC_READY.load(Ordering::Acquire)
        || !sender.rights.contains(IpcRights::SEND)
        || !receiver.rights.contains(IpcRights::RECEIVE)
        || bytes == 0
        || bytes as u32 > sender.quota_bytes
        || MESSAGE_COUNT.load(Ordering::Acquire) >= MAX_CHANNEL_MSGS
    {
        return Err(KernelError::InvalidState);
    }

    let rx_idx = endpoint_index(receiver.id)?;
    unsafe {
        let ep = ENDPOINTS[rx_idx];
        if !ep.active || ep.owner_pid == 0 || !ep.rights.contains(IpcRights::RECEIVE) {
            return Err(KernelError::InvalidState);
        }
        if ep.quota_msgs == 0 || ep.quota_bytes == 0 {
            return Err(KernelError::InvalidState);
        }
    }

    apply_dos_budget(rx_idx, bytes)?;

    let byte_now = QUEUE_BYTES[rx_idx].load(Ordering::Acquire);
    if byte_now.saturating_add(bytes as u32) > receiver.quota_bytes {
        BACKPRESSURE_REJECTS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::OutOfMemory);
    }

    if QUEUE_MSG_COUNT[rx_idx]
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
            if c >= receiver.quota_msgs || c as usize >= MAX_ENDPOINT_QUEUE_DEPTH {
                None
            } else {
                Some(c + 1)
            }
        })
        .is_err()
    {
        BACKPRESSURE_REJECTS.fetch_add(1, Ordering::AcqRel);
        return Err(KernelError::OutOfMemory);
    }

    let msg = Message {
        header: MessageHeader {
            src: sender.id,
            dst: receiver.id,
            opcode,
            len: bytes,
            flags: options.transfer_handle.is_some() as u16,
        },
        payload_hash,
    };

    let pos = QUEUE_TAIL[rx_idx].fetch_add(1, Ordering::AcqRel);
    let ring_idx = pos % MAX_CHANNEL_MSGS;
    unsafe {
        MESSAGE_RING[ring_idx] = MessageEnvelope {
            msg,
            priority: options.priority,
            qos: options.qos,
            trace: options.trace,
            transfer_handle: options.transfer_handle,
        };
    }

    QUEUE_BYTES[rx_idx].fetch_add(bytes as u32, Ordering::AcqRel);
    MESSAGE_COUNT.fetch_add(1, Ordering::AcqRel);

    trace_event(options.trace, receiver.id, 100);
    wake_waiter(receiver.id, WaitKind::Message);

    Ok(msg)
}

pub fn send_message(sender: Endpoint, receiver: Endpoint, opcode: u16, bytes: u16, payload_hash: u64) -> KernelResult<Message> {
    send_message_advanced(
        sender,
        receiver,
        opcode,
        bytes,
        payload_hash,
        SendOptions {
            priority: 1,
            qos: QosClass::BestEffort,
            deadline_tick: NOW_TICK.load(Ordering::Acquire) + 100,
            trace: TraceContext {
                flow_id: sender.id.0 as u64,
                message_id: MESSAGE_COUNT.load(Ordering::Acquire) as u64 + 1,
                parent_span: 0,
                hop: 0,
            },
            transfer_handle: None,
        },
    )
}

pub fn dequeue_message(receiver: Endpoint) -> KernelResult<(Message, Option<Handle>, TraceContext)> {
    if !IPC_READY.load(Ordering::Acquire) || !receiver.rights.contains(IpcRights::RECEIVE) {
        return Err(KernelError::InvalidState);
    }
    let rx_idx = endpoint_index(receiver.id)?;

    if QUEUE_MSG_COUNT[rx_idx]
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| (c > 0).then_some(c - 1))
        .is_err()
    {
        return Err(KernelError::InvalidState);
    }

    let pos = QUEUE_HEAD[rx_idx].fetch_add(1, Ordering::AcqRel);
    let ring_idx = pos % MAX_CHANNEL_MSGS;
    let env = unsafe { MESSAGE_RING[ring_idx] };
    unsafe {
        MESSAGE_RING[ring_idx] = MessageEnvelope::EMPTY;
    }

    QUEUE_BYTES[rx_idx].fetch_sub(env.msg.header.len as u32, Ordering::AcqRel);
    trace_event(env.trace, receiver.id, 101);
    let _meta = (env.priority, env.qos);
    Ok((env.msg, env.transfer_handle, env.trace))
}

pub fn share_memory(owner: Endpoint, guest: Endpoint, base: u64, size: u64, read_only: bool) -> KernelResult<SharedMemoryRegion> {
    if !IPC_READY.load(Ordering::Acquire)
        || !owner.rights.contains(IpcRights::SHARE_MEMORY)
        || !guest.rights.contains(IpcRights::SHARE_MEMORY)
        || base == 0
        || size == 0
        || (base & 0xFFF) != 0
        || SHM_COUNT.load(Ordering::Acquire) >= MAX_SHM_REGIONS
    {
        return Err(KernelError::InvalidState);
    }

    SHM_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(SharedMemoryRegion {
        owner: owner.id,
        guest: guest.id,
        base,
        size,
        read_only,
    })
}

pub fn wait_advanced(req: WaitRequest) -> KernelResult<Handle> {
    if !IPC_READY.load(Ordering::Acquire)
        || req.endpoint.0 == 0
        || req.timeout_ticks == 0
        || req.cancel_id == 0
    {
        return Err(KernelError::InvalidState);
    }

    let deadline = NOW_TICK.load(Ordering::Acquire) + req.timeout_ticks as u64;
    let mut i = 0;
    unsafe {
        while i < MAX_WAITERS {
            if !WAITERS[i].active {
                WAITERS[i] = WaiterRecord {
                    active: true,
                    endpoint: req.endpoint,
                    kind: req.kind,
                    deadline_tick: deadline,
                    cancel_id: req.cancel_id,
                    priority: req.priority,
                    qos: req.qos,
                    status: WaitStatus::Pending,
                };
                WAIT_COUNT.fetch_add(1, Ordering::AcqRel);
                trace_event(
                    TraceContext { flow_id: req.cancel_id, message_id: 0, parent_span: 0, hop: 0 },
                    req.endpoint,
                    200,
                );
                return Ok(Handle((i as u64) + 1));
            }
            i += 1;
        }
    }

    Err(KernelError::OutOfMemory)
}

pub fn poll_wait(handle: Handle) -> KernelResult<WaitStatus> {
    if !IPC_READY.load(Ordering::Acquire) || handle.0 == 0 {
        return Err(KernelError::InvalidState);
    }
    let idx = handle.0 as usize - 1;
    if idx >= MAX_WAITERS {
        return Err(KernelError::InvalidState);
    }

    let now = NOW_TICK.load(Ordering::Acquire);
    unsafe {
        let mut w = WAITERS[idx];
        if !w.active {
            return Err(KernelError::InvalidState);
        }
        if w.status == WaitStatus::Pending && now >= w.deadline_tick {
            w.status = WaitStatus::TimedOut;
            TIMEOUT_COUNT.fetch_add(1, Ordering::AcqRel);
            trace_event(
                TraceContext { flow_id: w.cancel_id, message_id: 0, parent_span: 0, hop: 0 },
                w.endpoint,
                201,
            );
            WAITERS[idx] = w;
        }
        Ok(WAITERS[idx].status)
    }
}

pub fn cancel_wait(cancel_id: u64) -> KernelResult<usize> {
    if !IPC_READY.load(Ordering::Acquire) || cancel_id == 0 {
        return Err(KernelError::InvalidState);
    }

    let mut cancelled = 0;
    unsafe {
        let mut i = 0;
        while i < MAX_WAITERS {
            if WAITERS[i].active && WAITERS[i].cancel_id == cancel_id && WAITERS[i].status == WaitStatus::Pending {
                WAITERS[i].status = WaitStatus::Cancelled;
                cancelled += 1;
            }
            i += 1;
        }
    }

    if cancelled > 0 {
        CANCEL_COUNT.fetch_add(cancelled, Ordering::AcqRel);
    }
    Ok(cancelled)
}

pub fn wait(token: WaitToken) -> KernelResult<()> {
    let h = wait_advanced(WaitRequest {
        endpoint: token.endpoint,
        kind: token.kind,
        timeout_ticks: token.timeout_ticks,
        priority: 1,
        qos: QosClass::BestEffort,
        cancel_id: token.endpoint.0 as u64,
    })?;
    match poll_wait(h)? {
        WaitStatus::Pending | WaitStatus::Woken => Ok(()),
        WaitStatus::TimedOut | WaitStatus::Cancelled => Err(KernelError::InvalidState),
    }
}

pub fn signal(ep: Endpoint, code: u16, data: u64) -> KernelResult<Event> {
    if !IPC_READY.load(Ordering::Acquire)
        || !ep.rights.contains(IpcRights::SIGNAL)
        || EVENT_COUNT.load(Ordering::Acquire) >= MAX_EVENTS
    {
        return Err(KernelError::InvalidState);
    }

    EVENT_COUNT.fetch_add(1, Ordering::AcqRel);
    wake_waiter(ep.id, WaitKind::Event);
    trace_event(
        TraceContext { flow_id: ep.id.0 as u64, message_id: code as u64, parent_span: 0, hop: 0 },
        ep.id,
        300,
    );
    Ok(Event {
        endpoint: ep.id,
        code,
        data,
    })
}

pub fn ipc_stats() -> (usize, usize, usize, usize, usize) {
    (
        ENDPOINT_COUNT.load(Ordering::Acquire),
        MESSAGE_COUNT.load(Ordering::Acquire),
        SHM_COUNT.load(Ordering::Acquire),
        WAIT_COUNT.load(Ordering::Acquire),
        EVENT_COUNT.load(Ordering::Acquire),
    )
}

pub fn ipc_advanced_stats() -> (usize, usize, usize, usize, usize, usize, usize) {
    (
        WAKE_COUNT.load(Ordering::Acquire),
        TIMEOUT_COUNT.load(Ordering::Acquire),
        CANCEL_COUNT.load(Ordering::Acquire),
        BACKPRESSURE_REJECTS.load(Ordering::Acquire),
        DOS_REJECTS.load(Ordering::Acquire),
        TRACE_COUNT.load(Ordering::Acquire),
        TRACE_DROPS.load(Ordering::Acquire),
    )
}

pub fn trace_snapshot() -> (usize, u64, u64, u16, EndpointId, u64) {
    let cnt = TRACE_COUNT.load(Ordering::Acquire);
    if cnt == 0 {
        return (0, 0, 0, 0, EndpointId(0), 0);
    }
    let idx = (cnt - 1).min(TRACE_RING_SIZE - 1);
    let ev = unsafe { TRACE_RING[idx] };
    (cnt, ev.flow_id, ev.message_id, ev.event_code, ev.endpoint, ev.tick)
}

#[cfg(test)]
pub fn reset_for_tests() {
    IPC_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static IPC_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn rights_all() -> IpcRights {
        IpcRights::SEND
            .union(IpcRights::RECEIVE)
            .union(IpcRights::SHARE_MEMORY)
            .union(IpcRights::SIGNAL)
    }

    #[test]
    fn channel_message_wait_signal_flow() {
        let _guard = IPC_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_ipc().expect("init");

        let ep_a = create_endpoint(10, rights_all(), 16, 4096).expect("ep-a");
        let ep_b = create_endpoint(11, rights_all(), 16, 4096).expect("ep-b");
        let (_ch, _h) = create_channel(ep_a, ep_b).expect("ch");

        let m = send_message(ep_a, ep_b, 7, 128, 0xAA55).expect("msg");
        assert_eq!(m.header.opcode, 7);

        let (m2, _, _) = dequeue_message(ep_b).expect("dequeue");
        assert_eq!(m2.header.opcode, 7);

        share_memory(ep_a, ep_b, 0x4000_0000, 0x2000, true).expect("shm");
        wait(WaitToken {
            endpoint: ep_b.id,
            kind: WaitKind::Message,
            timeout_ticks: 20,
        })
        .expect("wait");

        let ev = signal(ep_b, 42, 0xDEADBEEF).expect("event");
        assert_eq!(ev.code, 42);

        let stats = ipc_stats();
        assert_eq!(stats.0, 2);
        assert_eq!(stats.1, 1);
        assert_eq!(stats.2, 1);
    }

    #[test]
    fn rejects_misaligned_shared_memory() {
        let _guard = IPC_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_ipc().expect("init");

        let ep_a = create_endpoint(20, rights_all(), 8, 2048).expect("ep-a");
        let ep_b = create_endpoint(21, rights_all(), 8, 2048).expect("ep-b");

        assert!(share_memory(ep_a, ep_b, 0x1234, 0x2000, false).is_err());
    }

    #[test]
    fn advanced_ipc_mpmc_zero_copy_qos_timeout_observability() {
        let _guard = IPC_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_ipc().expect("init");

        let ep_a = create_endpoint(100, rights_all(), 4, 256).expect("a");
        let ep_b = create_endpoint(101, rights_all(), 4, 256).expect("b");

        let z = register_zero_copy(ep_a, 0x5000_0000, 0x4000).expect("zc");
        pin_zero_copy(z.handle, ep_a).expect("pin");
        seal_zero_copy(z.handle, ep_a).expect("seal");
        transfer_zero_copy_ownership(z.handle, ep_a, ep_b).expect("xfer-own");
        let shm = map_zero_copy_to_guest(z.handle, ep_b, ep_a, true).expect("map");
        assert_eq!(shm.size, 0x4000);

        let w1 = wait_advanced(WaitRequest {
            endpoint: ep_b.id,
            kind: WaitKind::Message,
            timeout_ticks: 10,
            priority: 3,
            qos: QosClass::LatencyCritical,
            cancel_id: 0xABCD,
        })
        .expect("w1");

        let msg = send_message_advanced(
            ep_a,
            ep_b,
            9,
            64,
            0x1234,
            SendOptions {
                priority: 4,
                qos: QosClass::LatencyCritical,
                deadline_tick: 5,
                trace: TraceContext {
                    flow_id: 77,
                    message_id: 88,
                    parent_span: 0,
                    hop: 1,
                },
                transfer_handle: Some(z.handle),
            },
        )
        .expect("send");
        assert_eq!(msg.header.flags, 1);
        assert_eq!(poll_wait(w1).expect("poll"), WaitStatus::Woken);

        let (rx, h, trace) = dequeue_message(ep_b).expect("rx");
        assert_eq!(rx.header.opcode, 9);
        assert_eq!(h.expect("handle").0, z.handle.0);
        assert_eq!(trace.flow_id, 77);

        let w2 = wait_advanced(WaitRequest {
            endpoint: ep_b.id,
            kind: WaitKind::Event,
            timeout_ticks: 3,
            priority: 1,
            qos: QosClass::Background,
            cancel_id: 0xEE,
        })
        .expect("w2");

        set_ipc_tick(100).expect("tick");
        assert_eq!(poll_wait(w2).expect("poll2"), WaitStatus::TimedOut);

        let w3 = wait_advanced(WaitRequest {
            endpoint: ep_b.id,
            kind: WaitKind::Event,
            timeout_ticks: 10,
            priority: 1,
            qos: QosClass::Background,
            cancel_id: 0xFF,
        })
        .expect("w3");
        assert_eq!(cancel_wait(0xFF).expect("cancel"), 1);
        assert_eq!(poll_wait(w3).expect("poll3"), WaitStatus::Cancelled);

        let (_, _, _, _, _, traces, _) = ipc_advanced_stats();
        assert!(traces >= 3);
        let snapshot = trace_snapshot();
        assert!(snapshot.0 >= 1);
    }
}
