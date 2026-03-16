use crate::{KernelError, KernelResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_SURFACES: usize = 4096;
pub const MAX_WINDOWS: usize = 1024;
pub const MAX_LAYERS: usize = 256;
pub const MAX_SWAPCHAIN_FRAMES: usize = 8;
pub const MAX_CONNECTORS: usize = 16;
pub const MAX_PLANES: usize = 64;
pub const MAX_GPU_QUEUES: usize = 16;
pub const MAX_FENCES: usize = 16384;
pub const MAX_INPUT_DEVICES: usize = 64;
pub const MAX_INPUT_EVENTS: usize = 8192;
pub const MAX_TIMELINES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PixelFormat {
    Rgba8888,
    Bgra8888,
    Rgb565,
    Rgba16161616f,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompositeMode {
    Opaque,
    AlphaBlend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PresentMode {
    VSync,
    Mailbox,
    Immediate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GpuDriverKind {
    SimpleFb,
    IntelLike,
    AmdLike,
    NvidiaLike,
    VirtioGpu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PlaneType {
    Primary,
    Overlay,
    Cursor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InputDeviceKind {
    Keyboard,
    Mouse,
    Touch,
    Ime,
    Accessibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FenceId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VramHandle(pub u32);

#[derive(Debug, Clone, Copy)]
pub struct Framebuffer {
    pub base: u64,
    pub width: u16,
    pub height: u16,
    pub stride: u16,
    pub format: PixelFormat,
}

#[derive(Debug, Clone, Copy)]
pub struct Surface {
    pub id: SurfaceId,
    pub width: u16,
    pub height: u16,
    pub format: PixelFormat,
    pub mode: CompositeMode,
}

#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub id: WindowId,
    pub surface: SurfaceId,
    pub x: i16,
    pub y: i16,
    pub z: i16,
    pub visible: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Swapchain {
    pub window: WindowId,
    pub present_mode: PresentMode,
    pub frames: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct DamageRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct DisplayMode {
    pub width: u16,
    pub height: u16,
    pub refresh_hz: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Connector {
    pub id: ConnectorId,
    pub connected: bool,
    pub mode: DisplayMode,
    pub hdr_capable: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Plane {
    pub id: PlaneId,
    pub plane_type: PlaneType,
    pub zpos: i16,
    pub attached_surface: Option<SurfaceId>,
}

#[derive(Debug, Clone, Copy)]
pub struct AtomicCommit {
    pub connector: ConnectorId,
    pub primary: PlaneId,
    pub overlay: Option<PlaneId>,
    pub mode: DisplayMode,
    pub vsync_target_ns: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct GpuDriver {
    pub kind: GpuDriverKind,
    pub queue_count: u8,
    pub kms_atomic: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct CommandSubmission {
    pub queue: u8,
    pub bytes: u32,
    pub timeline: TimelineId,
    pub sequence: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Fence {
    pub id: FenceId,
    pub timeline: TimelineId,
    pub sequence: u64,
    pub signaled: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct InputDevice {
    pub id: u16,
    pub kind: InputDeviceKind,
    pub poll_hz: u16,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct InputEvent {
    pub device_id: u16,
    pub code: u16,
    pub value: i32,
    pub timestamp_ns: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ColorProfile {
    pub srgb: bool,
    pub hdr: bool,
    pub max_nits: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct RenderPipelineConfig {
    pub accel_2d: bool,
    pub accel_3d: bool,
    pub color: ColorProfile,
}

static GFX_READY: AtomicBool = AtomicBool::new(false);
static NEXT_SURFACE: AtomicU32 = AtomicU32::new(1);
static NEXT_WINDOW: AtomicU32 = AtomicU32::new(1);
static NEXT_CONNECTOR: AtomicU32 = AtomicU32::new(1);
static NEXT_PLANE: AtomicU32 = AtomicU32::new(1);
static NEXT_FENCE: AtomicU64 = AtomicU64::new(1);
static NEXT_TIMELINE: AtomicU32 = AtomicU32::new(1);
static NEXT_VRAM_HANDLE: AtomicU32 = AtomicU32::new(1);

static SURFACE_COUNT: AtomicUsize = AtomicUsize::new(0);
static WINDOW_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAYER_COUNT: AtomicUsize = AtomicUsize::new(0);
static PRESENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static VSYNC_COUNT: AtomicUsize = AtomicUsize::new(0);

static CONNECTOR_COUNT: AtomicUsize = AtomicUsize::new(0);
static PLANE_COUNT: AtomicUsize = AtomicUsize::new(0);
static HOTPLUG_EVENTS: AtomicUsize = AtomicUsize::new(0);
static ATOMIC_COMMITS: AtomicUsize = AtomicUsize::new(0);
static FRAME_PACING_EVENTS: AtomicUsize = AtomicUsize::new(0);
static GPU_SUBMITS: AtomicUsize = AtomicUsize::new(0);
static VRAM_BYTES_USED: AtomicU64 = AtomicU64::new(0);
static FENCE_COUNT: AtomicUsize = AtomicUsize::new(0);
static INPUT_DEVICE_COUNT: AtomicUsize = AtomicUsize::new(0);
static INPUT_EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static IME_EVENTS: AtomicUsize = AtomicUsize::new(0);
static ACCESSIBILITY_EVENTS: AtomicUsize = AtomicUsize::new(0);
static HDR_PRESENTS: AtomicUsize = AtomicUsize::new(0);

static mut CURRENT_PIPELINE: RenderPipelineConfig = RenderPipelineConfig {
    accel_2d: false,
    accel_3d: false,
    color: ColorProfile {
        srgb: true,
        hdr: false,
        max_nits: 300,
    },
};
static mut CURRENT_GPU: Option<GpuDriver> = None;
static GPU_DRIVER_READY: AtomicBool = AtomicBool::new(false);
static mut TIMELINE_LAST_SEQ: [u64; MAX_TIMELINES] = [0; MAX_TIMELINES];

fn timeline_idx(id: TimelineId) -> KernelResult<usize> {
    let v = id.0 as usize;
    if v == 0 || v > MAX_TIMELINES {
        return Err(KernelError::InvalidState);
    }
    Ok(v - 1)
}

pub fn init_graphics(fb: Framebuffer) -> KernelResult<()> {
    if GFX_READY.swap(true, Ordering::SeqCst)
        || fb.base == 0
        || fb.width == 0
        || fb.height == 0
        || fb.stride < fb.width
    {
        return Err(KernelError::InvalidState);
    }

    NEXT_SURFACE.store(1, Ordering::Release);
    NEXT_WINDOW.store(1, Ordering::Release);
    NEXT_CONNECTOR.store(1, Ordering::Release);
    NEXT_PLANE.store(1, Ordering::Release);
    NEXT_FENCE.store(1, Ordering::Release);
    NEXT_TIMELINE.store(1, Ordering::Release);
    NEXT_VRAM_HANDLE.store(1, Ordering::Release);

    SURFACE_COUNT.store(0, Ordering::Release);
    WINDOW_COUNT.store(0, Ordering::Release);
    LAYER_COUNT.store(0, Ordering::Release);
    PRESENT_COUNT.store(0, Ordering::Release);
    VSYNC_COUNT.store(0, Ordering::Release);
    CONNECTOR_COUNT.store(0, Ordering::Release);
    PLANE_COUNT.store(0, Ordering::Release);
    HOTPLUG_EVENTS.store(0, Ordering::Release);
    ATOMIC_COMMITS.store(0, Ordering::Release);
    FRAME_PACING_EVENTS.store(0, Ordering::Release);
    GPU_SUBMITS.store(0, Ordering::Release);
    VRAM_BYTES_USED.store(0, Ordering::Release);
    FENCE_COUNT.store(0, Ordering::Release);
    INPUT_DEVICE_COUNT.store(0, Ordering::Release);
    INPUT_EVENT_COUNT.store(0, Ordering::Release);
    IME_EVENTS.store(0, Ordering::Release);
    ACCESSIBILITY_EVENTS.store(0, Ordering::Release);
    HDR_PRESENTS.store(0, Ordering::Release);

    unsafe {
        CURRENT_GPU = None;
        GPU_DRIVER_READY.store(false, Ordering::Release);
        CURRENT_PIPELINE = RenderPipelineConfig {
            accel_2d: false,
            accel_3d: false,
            color: ColorProfile {
                srgb: true,
                hdr: false,
                max_nits: 300,
            },
        };

        let mut i = 0;
        while i < MAX_TIMELINES {
            TIMELINE_LAST_SEQ[i] = 0;
            i += 1;
        }
    }

    Ok(())
}

pub fn init_gpu_driver(kind: GpuDriverKind, queue_count: u8, kms_atomic: bool) -> KernelResult<GpuDriver> {
    if !GFX_READY.load(Ordering::Acquire) || queue_count == 0 || queue_count as usize > MAX_GPU_QUEUES {
        return Err(KernelError::InvalidState);
    }
    let drv = GpuDriver {
        kind,
        queue_count,
        kms_atomic,
    };
    unsafe {
        CURRENT_GPU = Some(drv);
    }
    GPU_DRIVER_READY.store(true, Ordering::Release);
    Ok(drv)
}

pub fn register_connector(mode: DisplayMode, hdr_capable: bool) -> KernelResult<Connector> {
    if !GFX_READY.load(Ordering::Acquire)
        || mode.width == 0
        || mode.height == 0
        || mode.refresh_hz == 0
        || CONNECTOR_COUNT.load(Ordering::Acquire) >= MAX_CONNECTORS
    {
        return Err(KernelError::InvalidState);
    }

    let id = ConnectorId(NEXT_CONNECTOR.fetch_add(1, Ordering::AcqRel) as u16);
    CONNECTOR_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(Connector {
        id,
        connected: true,
        mode,
        hdr_capable,
    })
}

pub fn register_plane(plane_type: PlaneType, zpos: i16) -> KernelResult<Plane> {
    if !GFX_READY.load(Ordering::Acquire) || PLANE_COUNT.load(Ordering::Acquire) >= MAX_PLANES {
        return Err(KernelError::InvalidState);
    }
    let id = PlaneId(NEXT_PLANE.fetch_add(1, Ordering::AcqRel) as u16);
    PLANE_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(Plane {
        id,
        plane_type,
        zpos,
        attached_surface: None,
    })
}

pub fn connector_hotplug(connector: &mut Connector, connected: bool, mode: DisplayMode) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || mode.width == 0 || mode.height == 0 || mode.refresh_hz == 0 {
        return Err(KernelError::InvalidState);
    }
    connector.connected = connected;
    connector.mode = mode;
    HOTPLUG_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn atomic_commit(commit: AtomicCommit) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire)
        || commit.mode.width == 0
        || commit.mode.height == 0
        || commit.vsync_target_ns == 0
    {
        return Err(KernelError::InvalidState);
    }

    if !GPU_DRIVER_READY.load(Ordering::Acquire) {
        return Err(KernelError::InvalidState);
    }

    ATOMIC_COMMITS.fetch_add(1, Ordering::AcqRel);
    FRAME_PACING_EVENTS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn vram_alloc(bytes: u64, alignment: u64) -> KernelResult<VramHandle> {
    if !GFX_READY.load(Ordering::Acquire) || bytes == 0 || alignment == 0 || !alignment.is_power_of_two() {
        return Err(KernelError::InvalidState);
    }

    let handle = VramHandle(NEXT_VRAM_HANDLE.fetch_add(1, Ordering::AcqRel));
    VRAM_BYTES_USED.fetch_add(bytes, Ordering::AcqRel);
    Ok(handle)
}

pub fn vram_free(_handle: VramHandle, bytes: u64) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || bytes == 0 {
        return Err(KernelError::InvalidState);
    }
    VRAM_BYTES_USED.fetch_sub(bytes, Ordering::AcqRel);
    Ok(())
}

pub fn create_timeline() -> KernelResult<TimelineId> {
    if !GFX_READY.load(Ordering::Acquire) || NEXT_TIMELINE.load(Ordering::Acquire) as usize > MAX_TIMELINES {
        return Err(KernelError::InvalidState);
    }

    Ok(TimelineId(NEXT_TIMELINE.fetch_add(1, Ordering::AcqRel) as u16))
}

pub fn submit_commands(req: CommandSubmission) -> KernelResult<Fence> {
    if !GFX_READY.load(Ordering::Acquire) || req.bytes == 0 || req.queue as usize >= MAX_GPU_QUEUES {
        return Err(KernelError::InvalidState);
    }

    let idx = timeline_idx(req.timeline)?;
    unsafe {
        if req.sequence <= TIMELINE_LAST_SEQ[idx] {
            return Err(KernelError::InvalidState);
        }
        TIMELINE_LAST_SEQ[idx] = req.sequence;
    }

    GPU_SUBMITS.fetch_add(1, Ordering::AcqRel);
    let id = FenceId(NEXT_FENCE.fetch_add(1, Ordering::AcqRel));
    FENCE_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(Fence {
        id,
        timeline: req.timeline,
        sequence: req.sequence,
        signaled: false,
    })
}

pub fn signal_fence(fence: &mut Fence) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || fence.signaled {
        return Err(KernelError::InvalidState);
    }
    fence.signaled = true;
    Ok(())
}

pub fn register_input_device(kind: InputDeviceKind, poll_hz: u16) -> KernelResult<InputDevice> {
    if !GFX_READY.load(Ordering::Acquire)
        || poll_hz == 0
        || INPUT_DEVICE_COUNT.load(Ordering::Acquire) >= MAX_INPUT_DEVICES
    {
        return Err(KernelError::InvalidState);
    }

    let id = INPUT_DEVICE_COUNT.fetch_add(1, Ordering::AcqRel) as u16 + 1;
    Ok(InputDevice {
        id,
        kind,
        poll_hz,
        enabled: true,
    })
}

pub fn push_input_event(event: InputEvent, kind: InputDeviceKind) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire)
        || event.device_id == 0
        || event.timestamp_ns == 0
        || INPUT_EVENT_COUNT.load(Ordering::Acquire) >= MAX_INPUT_EVENTS
    {
        return Err(KernelError::InvalidState);
    }

    INPUT_EVENT_COUNT.fetch_add(1, Ordering::AcqRel);
    if kind == InputDeviceKind::Ime {
        IME_EVENTS.fetch_add(1, Ordering::AcqRel);
    }
    if kind == InputDeviceKind::Accessibility {
        ACCESSIBILITY_EVENTS.fetch_add(1, Ordering::AcqRel);
    }
    Ok(())
}

pub fn configure_render_pipeline(cfg: RenderPipelineConfig) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || (!cfg.color.srgb && !cfg.color.hdr) || cfg.color.max_nits == 0 {
        return Err(KernelError::InvalidState);
    }
    unsafe {
        CURRENT_PIPELINE = cfg;
    }
    Ok(())
}

pub fn compositor_tick(displays: usize, expected_vsync_ns: u64, actual_present_ns: u64) -> KernelResult<i64> {
    if !GFX_READY.load(Ordering::Acquire)
        || displays == 0
        || displays > MAX_CONNECTORS
        || expected_vsync_ns == 0
        || actual_present_ns == 0
    {
        return Err(KernelError::InvalidState);
    }

    FRAME_PACING_EVENTS.fetch_add(1, Ordering::AcqRel);
    let delta = actual_present_ns as i128 - expected_vsync_ns as i128;
    Ok(delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

pub fn create_surface(width: u16, height: u16, format: PixelFormat, mode: CompositeMode) -> KernelResult<Surface> {
    if !GFX_READY.load(Ordering::Acquire)
        || width == 0
        || height == 0
        || SURFACE_COUNT.load(Ordering::Acquire) >= MAX_SURFACES
    {
        return Err(KernelError::InvalidState);
    }

    let id = SurfaceId(NEXT_SURFACE.fetch_add(1, Ordering::AcqRel));
    SURFACE_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Surface {
        id,
        width,
        height,
        format,
        mode,
    })
}

pub fn create_window(surface: Surface, x: i16, y: i16, z: i16) -> KernelResult<Window> {
    if !GFX_READY.load(Ordering::Acquire) || WINDOW_COUNT.load(Ordering::Acquire) >= MAX_WINDOWS {
        return Err(KernelError::InvalidState);
    }

    let id = WindowId(NEXT_WINDOW.fetch_add(1, Ordering::AcqRel));
    WINDOW_COUNT.fetch_add(1, Ordering::AcqRel);
    LAYER_COUNT.fetch_add(1, Ordering::AcqRel);

    Ok(Window {
        id,
        surface: surface.id,
        x,
        y,
        z,
        visible: true,
    })
}

pub fn configure_swapchain(window: Window, present_mode: PresentMode, frames: u8) -> KernelResult<Swapchain> {
    if !GFX_READY.load(Ordering::Acquire) || !window.visible || frames == 0 || frames as usize > MAX_SWAPCHAIN_FRAMES {
        return Err(KernelError::InvalidState);
    }

    Ok(Swapchain {
        window: window.id,
        present_mode,
        frames,
    })
}

pub fn submit_composition(window: Window, damage: DamageRect) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || !window.visible || damage.w == 0 || damage.h == 0 {
        return Err(KernelError::InvalidState);
    }

    PRESENT_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn present(swapchain: Swapchain) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || swapchain.frames == 0 {
        return Err(KernelError::InvalidState);
    }

    if swapchain.present_mode == PresentMode::VSync {
        VSYNC_COUNT.fetch_add(1, Ordering::AcqRel);
    }

    if unsafe { CURRENT_PIPELINE.color.hdr } {
        HDR_PRESENTS.fetch_add(1, Ordering::AcqRel);
    }

    PRESENT_COUNT.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn hide_window(window: &mut Window) -> KernelResult<()> {
    if !GFX_READY.load(Ordering::Acquire) || !window.visible {
        return Err(KernelError::InvalidState);
    }

    window.visible = false;
    LAYER_COUNT.fetch_sub(1, Ordering::AcqRel);
    Ok(())
}

pub fn graphics_stats() -> (usize, usize, usize, usize, usize) {
    (
        SURFACE_COUNT.load(Ordering::Acquire),
        WINDOW_COUNT.load(Ordering::Acquire),
        LAYER_COUNT.load(Ordering::Acquire),
        PRESENT_COUNT.load(Ordering::Acquire),
        VSYNC_COUNT.load(Ordering::Acquire),
    )
}

pub fn graphics_advanced_stats() -> (usize, usize, usize, usize, usize, u64, usize, usize, usize, usize, usize, usize) {
    (
        CONNECTOR_COUNT.load(Ordering::Acquire),
        PLANE_COUNT.load(Ordering::Acquire),
        HOTPLUG_EVENTS.load(Ordering::Acquire),
        ATOMIC_COMMITS.load(Ordering::Acquire),
        FRAME_PACING_EVENTS.load(Ordering::Acquire),
        VRAM_BYTES_USED.load(Ordering::Acquire),
        GPU_SUBMITS.load(Ordering::Acquire),
        FENCE_COUNT.load(Ordering::Acquire),
        INPUT_DEVICE_COUNT.load(Ordering::Acquire),
        INPUT_EVENT_COUNT.load(Ordering::Acquire),
        IME_EVENTS.load(Ordering::Acquire),
        HDR_PRESENTS.load(Ordering::Acquire),
    )
}

#[cfg(test)]
pub fn reset_for_tests() {
    GFX_READY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static GFX_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn fb() -> Framebuffer {
        Framebuffer {
            base: 0xE000_0000,
            width: 1920,
            height: 1080,
            stride: 1920,
            format: PixelFormat::Bgra8888,
        }
    }

    #[test]
    fn surface_window_swapchain_present_flow() {
        let _guard = GFX_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_graphics(fb()).expect("init");

        let s = create_surface(1280, 720, PixelFormat::Bgra8888, CompositeMode::AlphaBlend).expect("surface");
        let mut w = create_window(s, 10, 20, 1).expect("window");
        let sc = configure_swapchain(w, PresentMode::VSync, 3).expect("swapchain");

        submit_composition(
            w,
            DamageRect {
                x: 0,
                y: 0,
                w: 100,
                h: 100,
            },
        )
        .expect("compose");

        present(sc).expect("present");
        hide_window(&mut w).expect("hide");

        let st = graphics_stats();
        assert_eq!(st.0, 1);
        assert_eq!(st.1, 1);
        assert_eq!(st.4, 1);
    }

    #[test]
    fn reject_invalid_framebuffer() {
        let _guard = GFX_TEST_LOCK.lock().expect("lock");
        reset_for_tests();

        assert!(init_graphics(Framebuffer {
            base: 0,
            width: 800,
            height: 600,
            stride: 800,
            format: PixelFormat::Rgba8888,
        })
        .is_err());
    }

    #[test]
    fn advanced_graphics_gpu_kms_vram_compositor_input_pipeline() {
        let _guard = GFX_TEST_LOCK.lock().expect("lock");
        reset_for_tests();
        init_graphics(fb()).expect("init");

        let _gpu = init_gpu_driver(GpuDriverKind::AmdLike, 8, true).expect("gpu");
        let mut conn = register_connector(
            DisplayMode {
                width: 2560,
                height: 1440,
                refresh_hz: 144,
            },
            true,
        )
        .expect("connector");
        connector_hotplug(
            &mut conn,
            true,
            DisplayMode {
                width: 3840,
                height: 2160,
                refresh_hz: 120,
            },
        )
        .expect("hotplug");

        let primary = register_plane(PlaneType::Primary, 0).expect("plane-primary");
        let overlay = register_plane(PlaneType::Overlay, 1).expect("plane-overlay");
        atomic_commit(AtomicCommit {
            connector: conn.id,
            primary: primary.id,
            overlay: Some(overlay.id),
            mode: conn.mode,
            vsync_target_ns: 16_666_667,
        })
        .expect("atomic");

        let alloc = vram_alloc(64 * 1024 * 1024, 4096).expect("vram");
        let timeline = create_timeline().expect("timeline");
        let mut fence = submit_commands(CommandSubmission {
            queue: 0,
            bytes: 4096,
            timeline,
            sequence: 1,
        })
        .expect("submit");
        signal_fence(&mut fence).expect("signal");
        vram_free(alloc, 64 * 1024 * 1024).expect("vram-free");

        configure_render_pipeline(RenderPipelineConfig {
            accel_2d: true,
            accel_3d: true,
            color: ColorProfile {
                srgb: true,
                hdr: true,
                max_nits: 1000,
            },
        })
        .expect("pipeline");

        let s = create_surface(1920, 1080, PixelFormat::Rgba16161616f, CompositeMode::AlphaBlend).expect("surf");
        let w = create_window(s, 0, 0, 0).expect("win");
        let sc = configure_swapchain(w, PresentMode::VSync, 3).expect("swap");
        submit_composition(
            w,
            DamageRect {
                x: 0,
                y: 0,
                w: 1920,
                h: 1080,
            },
        )
        .expect("comp");
        present(sc).expect("present");

        let drift = compositor_tick(2, 16_666_667, 16_700_000).expect("tick");
        assert!(drift > 0);

        let kbd = register_input_device(InputDeviceKind::Keyboard, 1000).expect("kbd");
        let ime = register_input_device(InputDeviceKind::Ime, 120).expect("ime");
        let a11y = register_input_device(InputDeviceKind::Accessibility, 60).expect("a11y");

        push_input_event(
            InputEvent {
                device_id: kbd.id,
                code: 30,
                value: 1,
                timestamp_ns: 1,
            },
            InputDeviceKind::Keyboard,
        )
        .expect("evt-kbd");
        push_input_event(
            InputEvent {
                device_id: ime.id,
                code: 1,
                value: 42,
                timestamp_ns: 2,
            },
            InputDeviceKind::Ime,
        )
        .expect("evt-ime");
        push_input_event(
            InputEvent {
                device_id: a11y.id,
                code: 2,
                value: 7,
                timestamp_ns: 3,
            },
            InputDeviceKind::Accessibility,
        )
        .expect("evt-a11y");

        let adv = graphics_advanced_stats();
        assert!(adv.0 >= 1);
        assert!(adv.1 >= 2);
        assert!(adv.2 >= 1);
        assert!(adv.3 >= 1);
        assert!(adv.4 >= 2);
        assert!(adv.6 >= 1);
        assert!(adv.7 >= 1);
        assert!(adv.8 >= 3);
        assert!(adv.9 >= 3);
        assert!(adv.10 >= 1);
        assert!(adv.11 >= 1);
    }
}
