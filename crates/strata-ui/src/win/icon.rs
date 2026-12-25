// SPDX-License-Identifier: CC0-1.0

//! Programmatic 32x32 ARGB layered-strata tray icons adapting to Windows taskbar theme
//! (`SystemUsesLightTheme`) with RAII `OwnedIcon` / GDI handle cleanup.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{copy_nonoverlapping, null_mut};

use anyhow::{Context, bail};
use strata_svc::win::{last_os_error, to_wide};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Graphics::Gdi::{
    BI_BITFIELDS, BITMAPINFO, BITMAPV5HEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS, DeleteObject, HGDIOBJ,
};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, DestroyIcon, HICON, ICONINFO};

use crate::state::TrayHealth;

const ICON_SIZE: usize = 32;
const PERSONALIZE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
const SYSTEM_LIGHT_VALUE: &str = "SystemUsesLightTheme";

pub struct OwnedIcon(HICON);

impl OwnedIcon {
    pub fn as_raw(&self) -> HICON {
        self.0
    }
}

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a uniquely owned `HICON` created by `CreateIconIndirect`.
            unsafe {
                DestroyIcon(self.0);
            }
        }
    }
}

struct OwnedGdiObj(HGDIOBJ);

impl Drop for OwnedGdiObj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a uniquely owned GDI bitmap handle freed once after `CreateIconIndirect` copies it.
            unsafe {
                DeleteObject(self.0);
            }
        }
    }
}

pub struct IconSet {
    healthy: OwnedIcon,
    running: OwnedIcon,
    standby: OwnedIcon,
    warning: OwnedIcon,
    error: OwnedIcon,
    stopped: OwnedIcon,
}

impl IconSet {
    pub fn build(light_taskbar: bool) -> anyhow::Result<Self> {
        Ok(Self {
            healthy: create_tray_icon(TrayHealth::Healthy, light_taskbar)?,
            running: create_tray_icon(TrayHealth::Running, light_taskbar)?,
            standby: create_tray_icon(TrayHealth::Standby, light_taskbar)?,
            warning: create_tray_icon(TrayHealth::Warning, light_taskbar)?,
            error: create_tray_icon(TrayHealth::Error, light_taskbar)?,
            stopped: create_tray_icon(TrayHealth::Stopped, light_taskbar)?,
        })
    }

    pub fn for_health(&self, health: TrayHealth) -> HICON {
        match health {
            TrayHealth::Healthy => self.healthy.as_raw(),
            TrayHealth::Running => self.running.as_raw(),
            TrayHealth::Standby => self.standby.as_raw(),
            TrayHealth::Warning => self.warning.as_raw(),
            TrayHealth::Error => self.error.as_raw(),
            TrayHealth::Stopped => self.stopped.as_raw(),
        }
    }
}

pub fn system_uses_light_theme() -> bool {
    let subkey_w = to_wide(PERSONALIZE_SUBKEY);
    let value_w = to_wide(SYSTEM_LIGHT_VALUE);
    let mut val = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: `subkey_w` and `value_w` are NUL-terminated UTF-16; `val` is a 4-byte writable buffer matching `size`.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut val).cast(),
            &mut size,
        )
    };
    rc == ERROR_SUCCESS && val != 0
}

fn put_pixel(buf: &mut [u8], x: usize, y: usize, r: u8, g: u8, b: u8, a: u8) {
    if x >= ICON_SIZE || y >= ICON_SIZE {
        return;
    }
    let idx = (y * ICON_SIZE + x) * 4;
    // Premultiply RGB by alpha for 32-bit ARGB Win32 tray icons.
    let alpha = u16::from(a);
    buf[idx] = ((u16::from(b) * alpha) / 255) as u8;
    buf[idx + 1] = ((u16::from(g) * alpha) / 255) as u8;
    buf[idx + 2] = ((u16::from(r) * alpha) / 255) as u8;
    buf[idx + 3] = a;
}

fn fill_rounded_rect(buf: &mut [u8], x0: usize, y0: usize, x1: usize, y1: usize, rgba: (u8, u8, u8, u8)) {
    for y in y0..=y1 {
        for x in x0..=x1 {
            let corner = (x == x0 || x == x1) && (y == y0 || y == y1);
            if !corner {
                put_pixel(buf, x, y, rgba.0, rgba.1, rgba.2, rgba.3);
            }
        }
    }
}

fn fill_circle(buf: &mut [u8], cx: i32, cy: i32, radius: i32, rgba: (u8, u8, u8, u8)) {
    let r2 = radius * radius;
    for y in (cy - radius).max(0)..=(cy + radius).min((ICON_SIZE - 1) as i32) {
        for x in (cx - radius).max(0)..=(cx + radius).min((ICON_SIZE - 1) as i32) {
            let dx = x - cx;
            let dy = y - cy;
            if dx * dx + dy * dy <= r2 {
                put_pixel(buf, x as usize, y as usize, rgba.0, rgba.1, rgba.2, rgba.3);
            }
        }
    }
}

fn render_strata_glyph(health: TrayHealth, light_taskbar: bool) -> [u8; ICON_SIZE * ICON_SIZE * 4] {
    let mut pixels = [0u8; ICON_SIZE * ICON_SIZE * 4];

    let (top, mid, bot, ring) = if health == TrayHealth::Stopped {
        if light_taskbar {
            ((100, 116, 139, 175), (100, 116, 139, 155), (100, 116, 139, 135), (248, 250, 252, 235))
        } else {
            ((148, 163, 184, 155), (148, 163, 184, 135), (148, 163, 184, 115), (15, 23, 42, 235))
        }
    } else if light_taskbar {
        ((30, 41, 59, 255), (51, 65, 85, 255), (71, 85, 105, 255), (248, 250, 252, 255))
    } else {
        ((248, 250, 252, 255), (203, 213, 225, 255), (148, 163, 184, 255), (15, 23, 42, 255))
    };

    // Three layered geological strata slabs with clean visual separation at 16px and 32px DPI scales.
    fill_rounded_rect(&mut pixels, 3, 4, 28, 9, top);
    fill_rounded_rect(&mut pixels, 3, 13, 28, 18, mid);
    fill_rounded_rect(&mut pixels, 3, 22, 28, 27, bot);

    let dot = match health {
        TrayHealth::Healthy => (34, 197, 94, 255),
        TrayHealth::Running => (59, 130, 246, 255),
        TrayHealth::Standby => (148, 163, 184, 255),
        TrayHealth::Warning => (245, 158, 11, 255),
        TrayHealth::Error => (239, 68, 68, 255),
        TrayHealth::Stopped => (100, 116, 139, 255),
    };

    // Contrasting halo + crisp status indicator dot in bottom-right corner.
    fill_circle(&mut pixels, 24, 24, 7, ring);
    fill_circle(&mut pixels, 24, 24, 5, dot);
    pixels
}

pub fn create_tray_icon(health: TrayHealth, light_taskbar: bool) -> anyhow::Result<OwnedIcon> {
    let pixels = render_strata_glyph(health, light_taskbar);

    let header = BITMAPV5HEADER {
        bV5Size: size_of::<BITMAPV5HEADER>() as u32,
        bV5Width: ICON_SIZE as i32,
        // Negative height requests a top-down DIB matching row-major `pixels`.
        bV5Height: -(ICON_SIZE as i32),
        bV5Planes: 1,
        bV5BitCount: 32,
        bV5Compression: BI_BITFIELDS,
        bV5RedMask: 0x00FF_0000,
        bV5GreenMask: 0x0000_FF00,
        bV5BlueMask: 0x0000_00FF,
        bV5AlphaMask: 0xFF00_0000,
        ..Default::default()
    };

    let mut bits: *mut c_void = null_mut();
    // SAFETY: `CreateDIBSection` inspects `bV5Size` at offset 0 of `BITMAPINFO`; `bits` receives a
    // `32 * 32 * 4`-byte writable DIB buffer owned by the returned `HBITMAP`.
    let color_bmp = unsafe {
        CreateDIBSection(null_mut(), (&raw const header).cast::<BITMAPINFO>(), DIB_RGB_COLORS, &mut bits, null_mut(), 0)
    };
    if color_bmp.is_null() {
        return Err(last_os_error()).context("CreateDIBSection(tray icon)");
    }
    let _color_guard = OwnedGdiObj(color_bmp);
    if bits.is_null() {
        return Err(last_os_error()).context("CreateDIBSection(tray icon) returned null pixel buffer");
    }

    // SAFETY: `bits` is a valid writable `ICON_SIZE * ICON_SIZE * 4` byte DIB buffer distinct from `pixels`.
    unsafe {
        copy_nonoverlapping(pixels.as_ptr(), bits.cast::<u8>(), pixels.len());
    }

    // All-zero 1-bpp AND mask (`32` rows x 4 bytes = 128 bytes); alpha channel controls transparency.
    let mask_bytes = [0u8; ICON_SIZE * (ICON_SIZE / 8)];
    // SAFETY: `mask_bytes` provides 128 bytes covering a 32x32 1-bpp monochrome bitmap.
    let mask_bmp = unsafe { CreateBitmap(ICON_SIZE as i32, ICON_SIZE as i32, 1, 1, mask_bytes.as_ptr().cast()) };
    if mask_bmp.is_null() {
        return Err(last_os_error()).context("CreateBitmap(tray icon mask)");
    }
    let _mask_guard = OwnedGdiObj(mask_bmp);

    let info = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask_bmp, hbmColor: color_bmp };
    // SAFETY: `info` references valid live `HBITMAP` handles; `CreateIconIndirect` copies both bitmaps.
    let hicon = unsafe { CreateIconIndirect(&info) };
    if hicon.is_null() {
        bail!("CreateIconIndirect(tray icon) failed: {}", last_os_error());
    }
    Ok(OwnedIcon(hicon))
}
