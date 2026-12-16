//! Display driver for DCENT_axe boards.
//!
//! When `display-ssd1306` feature is active: full SSD1306 OLED driver (128x32, I2C).
//! When `display-st7789` feature is active: full ST7789V i80 parallel LCD driver
//! (320x170 RGB565 on Lilygo T-Display S3 Nerd boards) rendering the shared
//! 128x32 `FrameBuffer` scaled 2x×4x cleanly centered on screen.
//! When `display-none` feature is active: no-op stub with the same API (headless boards).
//!
//! This file is the I2C **transport** only. Every routine that decides which
//! pixels are set — the 5x7 font, the glyph blitter, text/centred-text layout,
//! the bitmap / sparkline / progress-bar helpers, the XOR rectangle and the
//! notification queue's ordering rules — lives in the host-pure
//! [`crate::display_convert`] module so it can be executed, rendered to PNG and
//! asserted in the host test gate with no hardware. Same split as
//! `tmp451_convert.rs`/`tmp451.rs` and `pca9544_convert.rs`/`pca9544.rs`.
//!
//! The public API of `Ssd1306Display` is unchanged by that split, and
//! `display_convert`'s differential tests pin every drawing routine
//! byte-for-byte against the pre-split implementation.

// The notification record is shared by both variants so a `display-none` board
// and an SSD1306 board cannot drift apart on the queue's data shape.
pub use crate::display_convert::OledNotification;

// ============================================================================
// Headless stub — all display calls become no-ops, saves ~20KB flash
// ============================================================================
#[cfg(feature = "display-none")]
mod headless {
    use crate::i2c::I2cBus;

    pub struct Ssd1306Display {
        pub initialized: bool,
        pub inverted: bool,
        pub notifications: Vec<super::OledNotification>,
    }

    impl Ssd1306Display {
        pub fn new() -> Self {
            Self {
                initialized: false,
                inverted: false,
                notifications: Vec::new(),
            }
        }
        pub fn notify(&mut self, _l0: &str, _l1: &str, _l2: &str, _l3: &str) {}
        pub fn notify_urgent(&mut self, _l0: &str, _l1: &str, _l2: &str, _l3: &str) {}
        pub fn has_urgent_notification(&self) -> bool {
            false
        }
        pub fn show_notification_if_pending(&mut self, _i2c: &mut I2cBus<'_>) -> bool {
            false
        }
        pub fn init(&mut self, _i2c: &mut I2cBus<'_>) -> Result<(), crate::i2c::I2cError> {
            log::info!("Headless board — no display");
            Ok(())
        }
        pub fn set_flip(
            &mut self,
            _i2c: &mut I2cBus<'_>,
            _flip: bool,
        ) -> Result<(), crate::i2c::I2cError> {
            Ok(())
        }
        pub fn clear(&mut self) {}
        pub fn flush(&self, _i2c: &mut I2cBus<'_>) -> Result<(), crate::i2c::I2cError> {
            Ok(())
        }
        pub fn draw_char(&mut self, _x: usize, _y: usize, _ch: char) {}
        pub fn draw_text(&mut self, _x: usize, _y: usize, _text: &str) {}
        pub fn draw_centered(&mut self, _y: usize, _text: &str) {}
        pub fn set_pixel(&mut self, _x: usize, _y: usize, _on: bool) {}
        pub fn draw_hline(&mut self, _x: usize, _y: usize, _len: usize) {}
        pub fn draw_vline(&mut self, _x: usize, _y: usize, _len: usize) {}
        pub fn invert_display(&self, _i2c: &mut I2cBus<'_>, _invert: bool) {}
        pub fn set_contrast(&self, _i2c: &mut I2cBus<'_>, _brightness: u8) {}
        pub fn draw_bitmap(&mut self, _x: usize, _y: usize, _data: &[u8], _w: usize, _h: usize) {}
        pub fn draw_bitmap_2x(&mut self, _x: usize, _y: usize, _data: &[u8], _w: usize, _h: usize) {
        }
        pub fn draw_sparkline(&mut self, _x: usize, _y: usize, _values: &[f32], _bar_width: usize) {
        }
        pub fn draw_progress_bar(&mut self, _x: usize, _y: usize, _width: usize, _ratio: f32) {}
        pub fn show_status(
            &mut self,
            _i2c: &mut I2cBus<'_>,
            _l0: &str,
            _l1: &str,
            _l2: &str,
            _l3: &str,
        ) {
        }
    }
}

#[cfg(feature = "display-none")]
pub use headless::*;

// ============================================================================
// ST7789V 8-bit Intel 8080 parallel LCD driver (Lilygo T-Display S3 / Nerd)
// ============================================================================
#[cfg(feature = "display-st7789")]
mod st7789_lcd {
    use core::ffi::c_void;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    use esp_idf_hal::sys;

    use crate::display_convert::{FrameBuffer, HEIGHT, WIDTH};
    use crate::i2c::{I2cBus, I2cError};
    use crate::st7789_pins::{
        nerd_st7789_pin_map, NERD_ST7789_GAP_X, NERD_ST7789_GAP_Y, NERD_ST7789_HEIGHT,
        NERD_ST7789_PCLK_HZ, NERD_ST7789_WIDTH,
    };

    const CLEAR_STRIP_ROWS: usize = 10;
    const SCALE_X: usize = 2; // 128 * 2 = 256 px wide
    const SCALE_Y: usize = 4; // 32 * 4 = 128 px tall
    const ACTIVE_W: usize = WIDTH * SCALE_X;
    const X_OFFSET: i32 = ((NERD_ST7789_WIDTH - ACTIVE_W) / 2) as i32; // 32 px
    const Y_OFFSET: i32 = ((NERD_ST7789_HEIGHT - HEIGHT * SCALE_Y) / 2) as i32; // 21 px
    const FLUSH_FB_ROWS_PER_BAND: usize = 2; // 2 * 4 = 8 LCD rows -> 256 * 8 * 2 = 4096 B
    const DMA_PIXELS: usize = NERD_ST7789_WIDTH * CLEAR_STRIP_ROWS; // 320 * 10 = 3200 u16 (6400 B)
    const FG_RGB565: u16 = 0xFFFF; // Crisp white (endian-invariant on 8-bit i80 bus)
    const BG_RGB565: u16 = 0x0000; // True black
    const TRANS_TIMEOUT_US: i64 = 200_000;

    static I80_TRANS_DONE: AtomicBool = AtomicBool::new(true);

    unsafe extern "C" fn i80_trans_done_cb(
        _panel_io: sys::esp_lcd_panel_io_handle_t,
        _edata: *mut sys::esp_lcd_panel_io_event_data_t,
        _user_ctx: *mut c_void,
    ) -> bool {
        I80_TRANS_DONE.store(true, Ordering::Release);
        false
    }

    pub struct Ssd1306Display {
        framebuf: FrameBuffer,
        pub initialized: bool,
        pub inverted: bool,
        pub notifications: Vec<super::OledNotification>,
        i80_bus: sys::esp_lcd_i80_bus_handle_t,
        io_handle: sys::esp_lcd_panel_io_handle_t,
        panel_handle: sys::esp_lcd_panel_handle_t,
        dma_buf: *mut u16,
    }

    impl Drop for Ssd1306Display {
        fn drop(&mut self) {
            unsafe {
                if !self.panel_handle.is_null() {
                    let _ = sys::esp_lcd_panel_del(self.panel_handle);
                    self.panel_handle = ptr::null_mut();
                }
                if !self.io_handle.is_null() {
                    let _ = sys::esp_lcd_panel_io_del(self.io_handle);
                    self.io_handle = ptr::null_mut();
                }
                if !self.i80_bus.is_null() {
                    let _ = sys::esp_lcd_del_i80_bus(self.i80_bus);
                    self.i80_bus = ptr::null_mut();
                }
                if !self.dma_buf.is_null() {
                    sys::heap_caps_free(self.dma_buf as *mut c_void);
                    self.dma_buf = ptr::null_mut();
                }
            }
        }
    }

    impl Ssd1306Display {
        pub fn new() -> Self {
            Self {
                framebuf: FrameBuffer::new(),
                initialized: false,
                inverted: false,
                notifications: Vec::new(),
                i80_bus: ptr::null_mut(),
                io_handle: ptr::null_mut(),
                panel_handle: ptr::null_mut(),
                dma_buf: ptr::null_mut(),
            }
        }

        pub fn notify(&mut self, line0: &str, line1: &str, line2: &str, line3: &str) {
            if !self.initialized {
                return;
            }
            crate::display_convert::push_normal(&mut self.notifications, line0, line1, line2, line3);
        }

        pub fn notify_urgent(&mut self, line0: &str, line1: &str, line2: &str, line3: &str) {
            if !self.initialized {
                return;
            }
            crate::display_convert::push_urgent(&mut self.notifications, line0, line1, line2, line3);
        }

        pub fn has_urgent_notification(&self) -> bool {
            crate::display_convert::has_urgent(&self.notifications)
        }

        pub fn show_notification_if_pending(&mut self, i2c: &mut I2cBus<'_>) -> bool {
            if !self.initialized {
                self.notifications.clear();
                return false;
            }
            if let Some(notif) = crate::display_convert::take_next(&mut self.notifications) {
                self.show_status(i2c, &notif.line0, &notif.line1, &notif.line2, &notif.line3);
                true
            } else {
                false
            }
        }

        fn send_dma_strip(
            &self,
            x_start: i32,
            y_start: i32,
            x_end: i32,
            y_end: i32,
        ) -> Result<(), I2cError> {
            if self.panel_handle.is_null() || self.dma_buf.is_null() {
                return Err(I2cError::InitFailed("ST7789V not initialized".into()));
            }
            I80_TRANS_DONE.store(false, Ordering::Release);
            let rc = unsafe {
                sys::esp_lcd_panel_draw_bitmap(
                    self.panel_handle,
                    x_start,
                    y_start,
                    x_end,
                    y_end,
                    self.dma_buf as *const c_void,
                )
            };
            if rc != sys::ESP_OK {
                I80_TRANS_DONE.store(true, Ordering::Release);
                return Err(I2cError::InitFailed(format!(
                    "esp_lcd_panel_draw_bitmap failed: {rc}"
                )));
            }
            let deadline = unsafe { sys::esp_timer_get_time() } + TRANS_TIMEOUT_US;
            while !I80_TRANS_DONE.load(Ordering::Acquire) {
                if unsafe { sys::esp_timer_get_time() } >= deadline {
                    I80_TRANS_DONE.store(true, Ordering::Release);
                    return Err(I2cError::InitFailed("ST7789V DMA transfer timeout".into()));
                }
                std::thread::yield_now();
            }
            Ok(())
        }

        fn fill_screen_black(&self) -> Result<(), I2cError> {
            if self.dma_buf.is_null() {
                return Err(I2cError::InitFailed("ST7789V DMA buffer missing".into()));
            }
            let slice = unsafe { core::slice::from_raw_parts_mut(self.dma_buf, DMA_PIXELS) };
            slice.fill(BG_RGB565);
            let mut y = 0usize;
            while y < NERD_ST7789_HEIGHT {
                let rows = CLEAR_STRIP_ROWS.min(NERD_ST7789_HEIGHT - y);
                self.send_dma_strip(0, y as i32, NERD_ST7789_WIDTH as i32, (y + rows) as i32)?;
                y += rows;
            }
            Ok(())
        }

        pub fn init(&mut self, i2c: &mut I2cBus<'_>) -> Result<(), I2cError> {
            let pins = nerd_st7789_pin_map();

            // 1. Configure discrete control pins (RD=9 HIGH, PWR=15 HIGH, BL=38 initially LOW).
            let mut gpio_cfg: sys::gpio_config_t = unsafe { core::mem::zeroed() };
            gpio_cfg.pin_bit_mask =
                (1u64 << pins.backlight) | (1u64 << pins.rd) | (1u64 << pins.pwr);
            gpio_cfg.mode = sys::gpio_mode_t_GPIO_MODE_OUTPUT;
            let rc = unsafe { sys::gpio_config(&gpio_cfg) };
            if rc != sys::ESP_OK {
                return Err(I2cError::InitFailed(format!(
                    "ST7789V gpio_config failed: {rc}"
                )));
            }
            unsafe {
                let _ = sys::gpio_set_level(pins.rd, 1);
                let _ = sys::gpio_set_level(pins.backlight, 0);
                let _ = sys::gpio_set_level(pins.pwr, 1);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));

            // 2. Allocate 4-byte aligned DMA-capable strip buffer (6,400 B).
            let dma_ptr = unsafe {
                sys::heap_caps_calloc(DMA_PIXELS, core::mem::size_of::<u16>(), sys::MALLOC_CAP_DMA)
            } as *mut u16;
            if dma_ptr.is_null() {
                return Err(I2cError::InitFailed(
                    "ST7789V DMA draw buffer allocation failed".into(),
                ));
            }
            self.dma_buf = dma_ptr;

            // 3. Create Intel 8080 8-bit parallel bus.
            let mut bus_config: sys::esp_lcd_i80_bus_config_t = unsafe { core::mem::zeroed() };
            bus_config.dc_gpio_num = pins.dc;
            bus_config.wr_gpio_num = pins.wr;
            bus_config.clk_src = sys::soc_periph_lcd_clk_src_t_LCD_CLK_SRC_DEFAULT;
            for (slot, &gpio) in pins.data.iter().enumerate() {
                bus_config.data_gpio_nums[slot] = gpio;
            }
            bus_config.bus_width = 8;
            bus_config.max_transfer_bytes = DMA_PIXELS * core::mem::size_of::<u16>();
            bus_config.__bindgen_anon_1.psram_trans_align = 64;
            bus_config.sram_trans_align = 4;

            let rc = unsafe { sys::esp_lcd_new_i80_bus(&bus_config, &mut self.i80_bus) };
            if rc != sys::ESP_OK {
                return Err(I2cError::InitFailed(format!(
                    "esp_lcd_new_i80_bus failed: {rc}"
                )));
            }

            // 4. Attach panel IO with DMA-done callback.
            let mut io_config: sys::esp_lcd_panel_io_i80_config_t = unsafe { core::mem::zeroed() };
            io_config.cs_gpio_num = pins.cs;
            io_config.pclk_hz = NERD_ST7789_PCLK_HZ;
            io_config.trans_queue_depth = 4;
            io_config.on_color_trans_done = Some(i80_trans_done_cb);
            io_config.lcd_cmd_bits = 8;
            io_config.lcd_param_bits = 8;
            io_config.dc_levels.set_dc_idle_level(0);
            io_config.dc_levels.set_dc_cmd_level(0);
            io_config.dc_levels.set_dc_dummy_level(0);
            io_config.dc_levels.set_dc_data_level(1);

            let rc = unsafe {
                sys::esp_lcd_new_panel_io_i80(self.i80_bus, &io_config, &mut self.io_handle)
            };
            if rc != sys::ESP_OK {
                return Err(I2cError::InitFailed(format!(
                    "esp_lcd_new_panel_io_i80 failed: {rc}"
                )));
            }

            // 5. Install ST7789V panel driver (upstream T-Display S3 sequence).
            let mut panel_config: sys::esp_lcd_panel_dev_config_t = unsafe { core::mem::zeroed() };
            panel_config.reset_gpio_num = pins.rst;
            panel_config.__bindgen_anon_1.rgb_ele_order =
                sys::lcd_rgb_element_order_t_LCD_RGB_ELEMENT_ORDER_RGB;
            panel_config.bits_per_pixel = 16;

            let rc = unsafe {
                sys::esp_lcd_new_panel_st7789(self.io_handle, &panel_config, &mut self.panel_handle)
            };
            if rc != sys::ESP_OK {
                return Err(I2cError::InitFailed(format!(
                    "esp_lcd_new_panel_st7789 failed: {rc}"
                )));
            }

            let init_steps = unsafe {
                [
                    ("reset", sys::esp_lcd_panel_reset(self.panel_handle)),
                    ("init", sys::esp_lcd_panel_init(self.panel_handle)),
                    (
                        "invert_color",
                        sys::esp_lcd_panel_invert_color(self.panel_handle, true),
                    ),
                    (
                        "swap_xy",
                        sys::esp_lcd_panel_swap_xy(self.panel_handle, true),
                    ),
                    (
                        "mirror",
                        sys::esp_lcd_panel_mirror(self.panel_handle, true, false),
                    ),
                    (
                        "set_gap",
                        sys::esp_lcd_panel_set_gap(
                            self.panel_handle,
                            NERD_ST7789_GAP_X,
                            NERD_ST7789_GAP_Y,
                        ),
                    ),
                    (
                        "disp_on",
                        sys::esp_lcd_panel_disp_on_off(self.panel_handle, true),
                    ),
                ]
            };
            for (step, step_rc) in init_steps {
                if step_rc != sys::ESP_OK {
                    return Err(I2cError::InitFailed(format!(
                        "ST7789V {step} failed: {step_rc}"
                    )));
                }
            }

            self.initialized = true;
            self.clear();
            self.fill_screen_black()?;
            unsafe {
                let _ = sys::gpio_set_level(pins.backlight, 1);
            }
            self.flush(i2c)?;

            log::info!(
                "ST7789V i80 LCD initialized ({}x{}, Lilygo T-Display S3)",
                NERD_ST7789_WIDTH,
                NERD_ST7789_HEIGHT
            );
            Ok(())
        }

        pub fn set_flip(&mut self, _i2c: &mut I2cBus<'_>, flip: bool) -> Result<(), I2cError> {
            if !self.initialized || self.panel_handle.is_null() {
                return Ok(());
            }
            self.inverted = flip;
            let rc = if flip {
                unsafe { sys::esp_lcd_panel_mirror(self.panel_handle, false, true) }
            } else {
                unsafe { sys::esp_lcd_panel_mirror(self.panel_handle, true, false) }
            };
            if rc != sys::ESP_OK {
                return Err(I2cError::InitFailed(format!(
                    "ST7789V mirror failed: {rc}"
                )));
            }
            log::info!(
                "ST7789V display orientation: {}",
                if flip { "flipped 180" } else { "normal" }
            );
            Ok(())
        }

        pub fn clear(&mut self) {
            self.framebuf.clear();
        }

        pub fn flush(&self, _i2c: &mut I2cBus<'_>) -> Result<(), I2cError> {
            if !self.initialized || self.panel_handle.is_null() || self.dma_buf.is_null() {
                return Ok(());
            }
            let band_pixels = ACTIVE_W * FLUSH_FB_ROWS_PER_BAND * SCALE_Y;
            let buf = unsafe { core::slice::from_raw_parts_mut(self.dma_buf, band_pixels) };

            let mut fb_y0 = 0usize;
            while fb_y0 < HEIGHT {
                let rows_in_band = FLUSH_FB_ROWS_PER_BAND.min(HEIGHT - fb_y0);
                for dy in 0..rows_in_band {
                    let fb_y = fb_y0 + dy;
                    let base_lcd_row = dy * SCALE_Y;
                    for fb_x in 0..WIDTH {
                        let color = if self.framebuf.pixel(fb_x, fb_y) {
                            FG_RGB565
                        } else {
                            BG_RGB565
                        };
                        let x0 = fb_x * SCALE_X;
                        for sy in 0..SCALE_Y {
                            let row_off = (base_lcd_row + sy) * ACTIVE_W + x0;
                            buf[row_off] = color;
                            buf[row_off + 1] = color;
                        }
                    }
                }
                let lcd_y0 = Y_OFFSET + (fb_y0 * SCALE_Y) as i32;
                let lcd_y1 = Y_OFFSET + ((fb_y0 + rows_in_band) * SCALE_Y) as i32;
                self.send_dma_strip(X_OFFSET, lcd_y0, X_OFFSET + ACTIVE_W as i32, lcd_y1)?;
                fb_y0 += rows_in_band;
            }
            Ok(())
        }

        #[allow(dead_code)]
        pub fn draw_char(&mut self, x: usize, y: usize, ch: char) {
            self.framebuf.draw_char(x, y, ch);
        }

        pub fn draw_text(&mut self, x: usize, y: usize, text: &str) {
            self.framebuf.draw_text(x, y, text);
        }

        pub fn draw_centered(&mut self, y: usize, text: &str) {
            self.framebuf.draw_centered(y, text);
        }

        pub fn set_pixel(&mut self, x: usize, y: usize, on: bool) {
            self.framebuf.set_pixel(x, y, on);
        }

        pub fn draw_hline(&mut self, x: usize, y: usize, len: usize) {
            self.framebuf.draw_hline(x, y, len);
        }

        pub fn draw_vline(&mut self, x: usize, y: usize, len: usize) {
            self.framebuf.draw_vline(x, y, len);
        }

        pub fn invert_display(&self, _i2c: &mut I2cBus<'_>, invert: bool) {
            if !self.initialized || self.panel_handle.is_null() {
                return;
            }
            // T-Display S3 IPS panel uses hardware invert=true for normal black background.
            let _ = unsafe { sys::esp_lcd_panel_invert_color(self.panel_handle, !invert) };
        }

        pub fn set_contrast(&self, _i2c: &mut I2cBus<'_>, brightness: u8) {
            if !self.initialized {
                return;
            }
            let level = u32::from(brightness > 0);
            unsafe {
                let _ = sys::gpio_set_level(nerd_st7789_pin_map().backlight, level);
            }
        }

        pub fn draw_bitmap(&mut self, x: usize, y: usize, data: &[u8], w: usize, h: usize) {
            self.framebuf.draw_bitmap(x, y, data, w, h);
        }

        pub fn draw_bitmap_2x(&mut self, x: usize, y: usize, data: &[u8], w: usize, h: usize) {
            self.framebuf.draw_bitmap_2x(x, y, data, w, h);
        }

        pub fn draw_sparkline(&mut self, x: usize, y: usize, values: &[f32], bar_width: usize) {
            self.framebuf.draw_sparkline(x, y, values, bar_width);
        }

        pub fn draw_progress_bar(&mut self, x: usize, y: usize, width: usize, ratio: f32) {
            self.framebuf.draw_progress_bar(x, y, width, ratio);
        }

        pub fn xor_rect(&mut self, x: usize, y: usize, w: usize, h: usize) {
            if !self.initialized {
                return;
            }
            self.framebuf.xor_rect(x, y, w, h);
        }

        pub fn show_status(
            &mut self,
            i2c: &mut I2cBus<'_>,
            line0: &str,
            line1: &str,
            line2: &str,
            line3: &str,
        ) {
            if !self.initialized {
                return;
            }
            self.framebuf.draw_status([line0, line1, line2, line3]);
            let _ = self.flush(i2c);
        }
    }
}

#[cfg(feature = "display-st7789")]
pub use st7789_lcd::*;

// ============================================================================
// Full SSD1306 OLED driver
// ============================================================================
#[cfg(feature = "display-ssd1306")]
use crate::display_convert::{FrameBuffer, PAGES, WIDTH};
#[cfg(feature = "display-ssd1306")]
use crate::i2c::{I2cBus, I2cError};

#[cfg(feature = "display-ssd1306")]
/// SSD1306 I2C address (0x3C is standard for BitAxe OLED)
const SSD1306_ADDR: u8 = 0x3C;

#[cfg(feature = "display-ssd1306")]
const CMD_SINGLE: u8 = 0x00;
#[cfg(feature = "display-ssd1306")]
const CMD_STREAM: u8 = 0x00;
#[cfg(feature = "display-ssd1306")]
const DATA_STREAM: u8 = 0x40;

#[cfg(feature = "display-ssd1306")]
pub struct Ssd1306Display {
    /// Framebuffer: 4 pages of 128 bytes each (1 bit per pixel, column-major).
    /// All drawing lives in the host-pure `display_convert::FrameBuffer`.
    framebuf: FrameBuffer,
    /// Whether the display was successfully initialized
    pub initialized: bool,
    /// Whether the display is flipped 180 degrees
    pub inverted: bool,
    /// Notification queue — shown for 1 display tick then removed
    pub notifications: Vec<OledNotification>,
}

#[cfg(feature = "display-ssd1306")]
impl Ssd1306Display {
    /// Create a new display instance (uninitialized).
    pub fn new() -> Self {
        Self {
            framebuf: FrameBuffer::new(),
            initialized: false,
            inverted: false,
            notifications: Vec::new(),
        }
    }

    /// Push a non-urgent notification to display on a later OLED update tick.
    /// Keep this queue small so status pages are not starved by flavor chatter.
    pub fn notify(&mut self, line0: &str, line1: &str, line2: &str, line3: &str) {
        if !self.initialized {
            return;
        }
        crate::display_convert::push_normal(&mut self.notifications, line0, line1, line2, line3);
    }

    /// Push an urgent notification that preempts position 0 in the queue.
    /// Use for safety-critical messages (fan stall, thermal) that must not be dropped.
    pub fn notify_urgent(&mut self, line0: &str, line1: &str, line2: &str, line3: &str) {
        if !self.initialized {
            return;
        }
        crate::display_convert::push_urgent(&mut self.notifications, line0, line1, line2, line3);
    }

    /// Whether an urgent notification is waiting at the front of the queue.
    pub fn has_urgent_notification(&self) -> bool {
        crate::display_convert::has_urgent(&self.notifications)
    }

    /// Check if there's a pending notification. If so, display it and remove it.
    /// Returns true if a notification was shown (caller should skip normal display).
    pub fn show_notification_if_pending(&mut self, i2c: &mut I2cBus<'_>) -> bool {
        if !self.initialized {
            self.notifications.clear();
            return false;
        }
        if let Some(notif) = crate::display_convert::take_next(&mut self.notifications) {
            self.show_status(i2c, &notif.line0, &notif.line1, &notif.line2, &notif.line3);
            true
        } else {
            false
        }
    }

    /// Initialize the SSD1306 display. Returns Ok(()) if the display responds.
    /// Fails gracefully if no display is connected — mining continues without it.
    pub fn init(&mut self, i2c: &mut I2cBus<'_>) -> Result<(), I2cError> {
        // Check if display is present
        if !i2c.probe(SSD1306_ADDR) {
            log::warn!("No SSD1306 OLED found at 0x{:02X}", SSD1306_ADDR);
            return Err(I2cError::DeviceNotFound(SSD1306_ADDR));
        }

        // SSD1306 init sequence for 128x32
        let init_cmds: &[u8] = &[
            0xAE, // Display OFF
            0xD5, 0x80, // Set display clock divide ratio (default)
            0xA8, 0x1F, // Set multiplex ratio = 31 (32 rows - 1)
            0xD3, 0x00, // Set display offset = 0
            0x40, // Set display start line = 0
            0x8D, 0x14, // Enable charge pump (0x14 = enabled)
            0x20, 0x00, // Set memory addressing mode = horizontal
            0xA0, // Set segment re-map (column 0 = SEG0) — correct for BitAxe Gamma
            0xC0, // Set COM output scan direction (normal) — correct for BitAxe Gamma
            0xDA, 0x02, // Set COM pins hardware config (sequential, no remap)
            0x81, 0xCF, // Set contrast = 0xCF (high — good daylight readability)
            0xD9, 0xF1, // Set pre-charge period
            0xDB, 0x40, // Set VCOMH deselect level
            0xA4, // Display follows RAM content
            0xA6, // Normal display (not inverted)
            0xAF, // Display ON
        ];

        // Send init commands one at a time
        for &cmd in init_cmds {
            i2c.write(SSD1306_ADDR, &[CMD_SINGLE, cmd])?;
        }

        self.initialized = true;
        self.clear();
        self.flush(i2c)?;

        log::info!("SSD1306 OLED display initialized (128x32)");
        Ok(())
    }

    /// Flip the display 180 degrees (invert orientation).
    /// Useful when the BitAxe is mounted upside-down.
    pub fn set_flip(&mut self, i2c: &mut I2cBus<'_>, flip: bool) -> Result<(), I2cError> {
        if !self.initialized {
            return Ok(());
        }
        self.inverted = flip;
        if flip {
            // Flipped 180 degrees from default
            i2c.write(SSD1306_ADDR, &[CMD_SINGLE, 0xA1])?; // SEG re-map: col 127 = SEG0
            i2c.write(SSD1306_ADDR, &[CMD_SINGLE, 0xC8])?; // COM scan: remapped
        } else {
            // Default orientation (correct for BitAxe Gamma)
            i2c.write(SSD1306_ADDR, &[CMD_SINGLE, 0xA0])?; // SEG re-map: col 0 = SEG0
            i2c.write(SSD1306_ADDR, &[CMD_SINGLE, 0xC0])?; // COM scan: normal
        }
        log::info!(
            "Display orientation: {}",
            if flip { "flipped 180" } else { "normal" }
        );
        Ok(())
    }

    /// Clear the framebuffer (all pixels off).
    pub fn clear(&mut self) {
        self.framebuf.clear();
    }

    /// Flush the entire framebuffer to the display over I2C.
    pub fn flush(&self, i2c: &mut I2cBus<'_>) -> Result<(), I2cError> {
        if !self.initialized {
            return Ok(());
        }

        // Set column and page address range for full screen
        i2c.write(SSD1306_ADDR, &[CMD_STREAM, 0x21, 0x00, 0x7F])?; // Column 0-127
        i2c.write(SSD1306_ADDR, &[CMD_STREAM, 0x22, 0x00, (PAGES - 1) as u8])?; // Page 0-3

        // Send framebuffer data page by page (I2C max transaction ~128 bytes safe)
        for page in 0..PAGES {
            let mut buf = [0u8; WIDTH + 1];
            buf[0] = DATA_STREAM;
            buf[1..].copy_from_slice(self.framebuf.page(page));
            i2c.write(SSD1306_ADDR, &buf)?;
        }

        Ok(())
    }

    /// Draw a character at pixel position (x, y) using the built-in 5x7 font.
    /// y should be 0, 8, 16, or 24 for the 4 text rows.
    ///
    /// Kept (private, as it has always been) so this variant's method set stays
    /// aligned with the `display-none` stub's, which exposes `draw_char`
    /// publicly. That asymmetry predates this lane and is left for an O lane to
    /// resolve; removing the method here would widen it rather than close it.
    #[allow(dead_code)]
    fn draw_char(&mut self, x: usize, y: usize, ch: char) {
        self.framebuf.draw_char(x, y, ch);
    }

    /// Draw a text string at pixel position (x, y).
    /// Characters are 6px wide (5px glyph + 1px spacing).
    pub fn draw_text(&mut self, x: usize, y: usize, text: &str) {
        self.framebuf.draw_text(x, y, text);
    }

    /// Draw centered text on a given row (y = 0, 8, 16, or 24).
    pub fn draw_centered(&mut self, y: usize, text: &str) {
        self.framebuf.draw_centered(y, text);
    }

    /// Set a single pixel in the framebuffer.
    pub fn set_pixel(&mut self, x: usize, y: usize, on: bool) {
        self.framebuf.set_pixel(x, y, on);
    }

    /// Draw a horizontal line from (x, y) for `len` pixels.
    pub fn draw_hline(&mut self, x: usize, y: usize, len: usize) {
        self.framebuf.draw_hline(x, y, len);
    }

    /// Draw a vertical line from (x, y) for `len` pixels.
    pub fn draw_vline(&mut self, x: usize, y: usize, len: usize) {
        self.framebuf.draw_vline(x, y, len);
    }

    /// Invert the display (swap black/white) via SSD1306 command.
    /// Zero framebuffer cost — just a display mode toggle.
    pub fn invert_display(&self, i2c: &mut I2cBus<'_>, invert: bool) {
        if !self.initialized {
            return;
        }
        let cmd = if invert { 0xA7 } else { 0xA6 };
        let _ = i2c.write(SSD1306_ADDR, &[CMD_SINGLE, cmd]);
    }

    /// Set display contrast (brightness) via SSD1306 command (0x00-0xFF).
    /// Useful for breathing effects, dramatic reveals, and visual "sound effects".
    pub fn set_contrast(&self, i2c: &mut I2cBus<'_>, brightness: u8) {
        if !self.initialized {
            return;
        }
        // Must be a single I2C transaction — 0x81 expects its parameter
        // byte within the same STOP. Split writes cause silent failure.
        let _ = i2c.write(SSD1306_ADDR, &[CMD_STREAM, 0x81, brightness]);
    }

    /// Draw a 1-bit bitmap at pixel position (x, y).
    /// `data` is column-major: each byte is 8 vertical pixels, LSB = top.
    /// `w` = width in pixels, `h` = height in pixels (must be multiple of 8).
    pub fn draw_bitmap(&mut self, x: usize, y: usize, data: &[u8], w: usize, h: usize) {
        self.framebuf.draw_bitmap(x, y, data, w, h);
    }

    /// Draw a 1-bit bitmap scaled 2x. Used for full-height companion moments.
    pub fn draw_bitmap_2x(&mut self, x: usize, y: usize, data: &[u8], w: usize, h: usize) {
        self.framebuf.draw_bitmap_2x(x, y, data, w, h);
    }

    /// Draw a sparkline using block characters (▁▂▃▄▅▆▇█).
    /// `values` is a slice of normalized values (0.0 - 1.0).
    /// Drawn at pixel row `y` (top of the sparkline area), spanning 8 pixels tall.
    /// Each value gets `bar_width` pixels wide.
    pub fn draw_sparkline(&mut self, x: usize, y: usize, values: &[f32], bar_width: usize) {
        self.framebuf.draw_sparkline(x, y, values, bar_width);
    }

    /// Draw a progress bar at (x, y) with given width and fill ratio (0.0-1.0).
    pub fn draw_progress_bar(&mut self, x: usize, y: usize, width: usize, ratio: f32) {
        self.framebuf.draw_progress_bar(x, y, width, ratio);
    }

    /// XOR a rectangular region — toggles all pixels in the area.
    /// Used for inverted text boxes (e.g., Matrix rain stat overlays).
    pub fn xor_rect(&mut self, x: usize, y: usize, w: usize, h: usize) {
        if !self.initialized {
            return;
        }
        self.framebuf.xor_rect(x, y, w, h);
    }

    /// Show a simple 4-line status screen. Each line is centered.
    /// Pass empty string "" to skip a line.
    pub fn show_status(
        &mut self,
        i2c: &mut I2cBus<'_>,
        line0: &str,
        line1: &str,
        line2: &str,
        line3: &str,
    ) {
        if !self.initialized {
            return;
        }
        self.framebuf.draw_status([line0, line1, line2, line3]);
        let _ = self.flush(i2c);
    }
}
