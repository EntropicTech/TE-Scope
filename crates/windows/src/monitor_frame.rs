//! Native move and resize hit testing for the borderless telemetry monitor.

use std::ptr;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::ScreenToClient,
    System::Threading::GetCurrentThreadId,
    UI::{
        HiDpi::GetDpiForWindow,
        Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass},
        WindowsAndMessaging::{
            GetClientRect, GetWindowThreadProcessId, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT,
            HTCAPTION, HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT, IsZoomed,
            WM_NCDESTROY, WM_NCHITTEST,
        },
    },
};

pub const TOP_MARGIN: i8 = 20;

pub fn set_borderless_hit_testing(enabled: bool) -> bool {
    let window = crate::tray::monitor_window();
    // The HWND is a top-level window owned by this process. Subclassing must run on
    // the same GUI thread that owns it. The callback receives no borrowed state.
    unsafe {
        if window.is_null()
            || GetWindowThreadProcessId(window, ptr::null_mut()) != GetCurrentThreadId()
        {
            return false;
        }
        if enabled {
            SetWindowSubclass(window, Some(window_proc), 0, 0) != 0
        } else {
            RemoveWindowSubclass(window, Some(window_proc), 0) != 0
        }
    }
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _data: usize,
) -> LRESULT {
    if message == WM_NCHITTEST {
        // WM_NCHITTEST packs signed screen coordinates. The cursor can be on a display
        // to the left of or above the primary display.
        let mut point = POINT {
            x: lparam as i16 as i32,
            y: (lparam >> 16) as i16 as i32,
        };
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // Windows supplies the live HWND on its owner thread. Both buffers are initialized
        // and writable for the synchronous calls.
        unsafe {
            if ScreenToClient(window, &mut point) != 0
                && GetClientRect(window, &mut rect) != 0
                && (0..rect.right).contains(&point.x)
                && (0..rect.bottom).contains(&point.y)
            {
                let dpi = GetDpiForWindow(window).max(96);
                let scale = |logical: i32| (logical * dpi as i32 + 48) / 96;
                return hit_test(
                    point,
                    rect.right,
                    rect.bottom,
                    scale(6),
                    scale(i32::from(TOP_MARGIN)),
                    IsZoomed(window) != 0,
                ) as LRESULT;
            }
        }
    }
    if message == WM_NCDESTROY {
        // Remove this exact callback while the owning HWND is still valid.
        unsafe { RemoveWindowSubclass(window, Some(window_proc), id) };
    }
    // Continue the subclass chain for the current window message.
    unsafe { DefSubclassProc(window, message, wparam, lparam) }
}

fn hit_test(
    point: POINT,
    width: i32,
    height: i32,
    edge: i32,
    top_margin: i32,
    maximized: bool,
) -> u32 {
    if !maximized {
        let left = point.x < edge;
        let right = point.x >= width - edge;
        let top = point.y < edge;
        let bottom = point.y >= height - edge;
        let corner = edge * 2;
        let final_left = point.x < corner;
        let final_right = point.x >= width - corner;
        let upper = point.y < corner;
        let lower = point.y >= height - corner;
        if (top && final_left) || (left && upper) {
            return HTTOPLEFT;
        }
        if (top && final_right) || (right && upper) {
            return HTTOPRIGHT;
        }
        if (bottom && final_left) || (left && lower) {
            return HTBOTTOMLEFT;
        }
        if (bottom && final_right) || (right && lower) {
            return HTBOTTOMRIGHT;
        }
        if top {
            return HTTOP;
        }
        if bottom {
            return HTBOTTOM;
        }
        if left {
            return HTLEFT;
        }
        if right {
            return HTRIGHT;
        }
    }
    if point.y < top_margin {
        HTCAPTION
    } else {
        HTCLIENT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borderless_edges_resize_and_only_the_top_margin_moves() {
        let hit = |x, y| hit_test(POINT { x, y }, 400, 350, 6, 20, false);
        assert_eq!(hit(200, 4), HTTOP);
        assert_eq!(hit(200, 347), HTBOTTOM);
        assert_eq!(hit(4, 21), HTLEFT);
        assert_eq!(hit(397, 22), HTRIGHT);
        assert_eq!(hit(10, 3), HTTOPLEFT);
        assert_eq!(hit(396, 8), HTTOPRIGHT);
        assert_eq!(hit(7, 346), HTBOTTOMLEFT);
        assert_eq!(hit(396, 343), HTBOTTOMRIGHT);
        assert_eq!(hit(200, 12), HTCAPTION);
        assert_eq!(hit(200, 22), HTCLIENT);
        assert_eq!(
            hit_test(POINT { x: 400, y: 200 }, 600, 550, 9, 30, true),
            HTCLIENT
        );
        assert_eq!(
            hit_test(POINT { x: 100, y: 24 }, 600, 550, 9, 30, false),
            HTCAPTION
        );
    }
}
