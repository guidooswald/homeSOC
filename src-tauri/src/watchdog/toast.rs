use std::sync::Once;

static REGISTER_AUMID_ONCE: Once = Once::new();

#[cfg(target_os = "windows")]
const HOMESOC_AUMID: &str = "com.guidooswald.homesoc";

fn sanitize_toast_text(input: &str, max_chars: usize) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

#[cfg(target_os = "windows")]
fn ensure_aumid_registered() {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    REGISTER_AUMID_ONCE.call_once(|| {
        let subkey: Vec<u16> = format!(r"Software\Classes\AppUserModelId\{HOMESOC_AUMID}")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let value_name: Vec<u16> = "DisplayName"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let value_data: Vec<u16> = "HomeSOC"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_SUCCESS && !hkey.is_null() {
            let byte_len = (value_data.len() * std::mem::size_of::<u16>()) as u32;
            unsafe {
                let _ = RegSetValueExW(
                    hkey,
                    value_name.as_ptr(),
                    0,
                    REG_SZ,
                    value_data.as_ptr() as *const u8,
                    byte_len,
                );
                let _ = RegCloseKey(hkey);
            }
        }
    });
}

pub fn send_windows_toast(title: &str, body: &str) {
    let safe_title = sanitize_toast_text(title, 96);
    let safe_body = sanitize_toast_text(body, 240);

    #[cfg(target_os = "windows")]
    {
        let _ = std::thread::Builder::new()
            .name("homesoc-toast".to_string())
            .spawn(move || {
                use tauri_winrt_notification::{Sound, Toast};
                ensure_aumid_registered();
                let res = Toast::new(HOMESOC_AUMID)
                    .title(&safe_title)
                    .text1(&safe_body)
                    .sound(Some(Sound::Default))
                    .show();
                if res.is_err() {
                    let _ = Toast::new(Toast::POWERSHELL_APP_ID)
                        .title(&safe_title)
                        .text1(&safe_body)
                        .sound(Some(Sound::Default))
                        .show();
                }
            });
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (safe_title, safe_body);
        let _ = &REGISTER_AUMID_ONCE;
    }
}
