//! The few calls to Windows that Rust's standard library doesn't offer: who may get at a file or a folder, and making one that is private from its
//! first moment. Apart from the program, which forbids unsafe code. What a list of rights means is judged in `strangers`, in safe code, tested anywhere.

/// Who else may get at something with these rights: its owner and list as Windows writes them (SDDL), `me` as it writes this user. Empty: only
/// this user, the system and the machine's administrators, who can take any file here, as root can elsewhere. Whatever isn't understood counts as a stranger.
pub fn strangers(sddl: &str, me: &str) -> Vec<String> {
    let trusted = |who: &str| who == me || matches!(who, "SY" | "BA" | "S-1-5-18" | "S-1-5-32-544");
    let Some((owner, list)) = sddl.strip_prefix("O:").and_then(|s| s.split_once("D:")) else { return vec![format!("not understood: {sddl}")] };
    let mut out = Vec::new();
    if !trusted(owner) {
        out.push(format!("its owner {owner}")); // who owns it can give themselves any right
    }
    // No list at all lets everybody in; an empty one, "D:", nobody.
    if list.contains("NO_ACCESS_CONTROL") {
        out.push("everybody (it has no list of rights)".into());
    }
    let entries = list.find('(').map_or("", |at| &list[at..]);
    for entry in entries.split_terminator(')') {
        let parts: Vec<&str> = entry.strip_prefix('(').unwrap_or_default().split(';').collect();
        match parts[..] {
            ["D", ..] => {} // takes rights away
            // CO: whoever makes a file in the folder has it, and only those named here can. OW: its owner, judged above.
            ["A", flags, _, "", "", who] if trusted(who) || who == "OW" || who == "CO" && flags.as_bytes().chunks(2).any(|f| f == b"IO") => {}
            ["A", _, rights, "", "", who] => out.push(format!("{who} ({rights})")),
            _ => out.push(format!("not understood: {entry})")),
        }
    }
    out
}

#[cfg(windows)]
pub use os::*;

#[cfg(windows)]
mod os {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{Error, Result};
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle as _, AsRawSocket, FromRawHandle as _};
    use std::path::{Component, Path, Prefix};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation};
    use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
    use windows_sys::Win32::Networking::WinSock::{SIO_TCP_INITIAL_RTO, SOCKET, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS, TCP_INITIAL_RTO_PARAMETERS, WSAIoctl};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount, OpenProcessToken};

    const WHAT: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

    fn wide(s: impl AsRef<std::ffi::OsStr>) -> Result<Vec<u16>> {
        let mut w: Vec<u16> = s.as_ref().encode_wide().collect();
        if w.contains(&0) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        w.push(0);
        Ok(w)
    }

    /// A path for a call to Windows. They take a long one only when it is whole and has `\\?\` in front, as Rust writes it for its own calls.
    pub(super) fn wide_path(path: &Path) -> Result<Vec<u16>> {
        const SHORT: usize = 240; // 247 for a folder, and it is in units of Windows
        let whole = std::path::absolute(path)?;
        let units = wide(&whole)?;
        if units.len() <= SHORT {
            return wide(path);
        }
        let mut out = std::ffi::OsString::new();
        match whole.components().next() {
            Some(Component::Prefix(p)) => match p.kind() {
                Prefix::Disk(_) => out.push(r"\\?\"),
                Prefix::UNC(..) => {
                    out.push(r"\\?\UNC");
                    return wide(out).map(|mut w| {
                        w.pop();
                        w.extend_from_slice(&units[1..]); // one of the two in front of the server's name goes
                        w
                    });
                }
                _ => {} // it is written so already, or names a device
            },
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        }
        out.push(whole);
        wide(out)
    }

    /// Memory that Windows gave with LocalAlloc, given back at the end.
    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            // SAFETY: only made from a pointer that a call says is to be freed with LocalFree, and only once.
            unsafe { LocalFree(self.0) };
        }
    }

    /// The text at `p`, which ends with a zero.
    ///
    /// # Safety
    /// `p` points to such a text.
    unsafe fn text(p: *const u16) -> String {
        // SAFETY: the caller's promise: every unit up to the zero can be read.
        let s = unsafe { std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count()) };
        String::from_utf16_lossy(s)
    }

    /// This user as Windows numbers them, "S-1-5-21-...".
    fn my_sid() -> Result<String> {
        // SAFETY: the token is closed on every way out; the buffer is as long as said, and aligned for TOKEN_USER, as u64 is.
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(Error::last_os_error());
            }
            let mut buf = [0u64; 32]; // a TOKEN_USER and the longest id, 68 bytes
            let mut len = 0;
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len);
            let failed = Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                return Err(failed);
            }
            let mut out = null_mut();
            if ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut out) == 0 {
                return Err(Error::last_os_error());
            }
            let _free = Local(out.cast());
            Ok(text(out))
        }
    }

    fn descriptor(sddl: &str) -> Result<Local> {
        let (sddl, mut out) = (wide(sddl)?, null_mut());
        // SAFETY: a text that ends with a zero, and a place for the answer.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut out, null_mut()) } == 0 {
            return Err(Error::last_os_error());
        }
        Ok(Local(out))
    }

    fn written(sd: PSECURITY_DESCRIPTOR) -> Result<String> {
        let mut out = null_mut();
        // SAFETY: `sd` is one that Windows made and that its owner still holds.
        unsafe {
            if ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, WHAT, &mut out, null_mut()) == 0 {
                return Err(Error::last_os_error());
            }
            let _free = Local(out.cast());
            Ok(text(out))
        }
    }

    /// Who else may get at the file or folder at `path`: see `super::strangers`.
    pub fn strangers_at(path: &Path) -> Result<Vec<String>> {
        // Windows shortens some users ("LA"): so this one is written by it as well.
        let mine = written(descriptor(&format!("O:{}D:", my_sid()?))?.0)?;
        let me = mine.strip_prefix("O:").and_then(|s| s.split("D:").next()).unwrap_or_default();
        if me.is_empty() {
            return Err(Error::other(format!("who this user is can't be read in {mine}")));
        }
        let (path, mut sd) = (wide_path(path)?, null_mut());
        // SAFETY: a text that ends with a zero; what isn't wanted may be null; the descriptor is freed by Local.
        let code = unsafe { GetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, WHAT, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd) };
        if code != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(code as i32));
        }
        let sd = Local(sd);
        Ok(super::strangers(&written(sd.0)?, me))
    }

    /// This user, the system and administrators, and nothing that the folder above would add. `inherit`: also for what is made in it.
    fn mine_alone<T>(inherit: &str, make: impl FnOnce(&SECURITY_ATTRIBUTES) -> Result<T>) -> Result<T> {
        let me = my_sid()?;
        let sd = descriptor(&format!("O:{me}D:P(A;{inherit};FA;;;{me})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)"))?;
        make(&SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 })
    }

    /// Makes the folder `path`, for this user alone.
    pub fn create_dir(path: &Path) -> Result<()> {
        let path = wide_path(path)?;
        // SAFETY: a text that ends with a zero, and rights that live until the call is over.
        mine_alone("OICI", |sa| if unsafe { CreateDirectoryW(path.as_ptr(), sa) } == 0 { Err(Error::last_os_error()) } else { Ok(()) })
    }

    /// Makes the file `path` for this user alone, open to write and read. One that is there is an error.
    pub fn create_new(path: &Path) -> Result<File> {
        let path = wide_path(path)?;
        mine_alone("", |sa| {
            // Shared as Rust's own files are.
            // SAFETY: a text that ends with a zero, and rights that live until the call is over.
            let h = unsafe { CreateFileW(path.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut()) };
            if h == INVALID_HANDLE_VALUE {
                return Err(Error::last_os_error());
            }
            // SAFETY: a new handle to a file, and nobody else has it.
            Ok(unsafe { File::from_raw_handle(h) })
        })
    }

    /// Which file it is, whatever its name: the drive and the number on it.
    pub fn id(file: &File) -> Result<(u64, u64)> {
        // SAFETY: a struct of numbers, for which zeros are good, and an open handle.
        unsafe {
            let mut i: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(file.as_raw_handle(), &mut i) == 0 {
                return Err(Error::last_os_error());
            }
            Ok((i.dwVolumeSerialNumber.into(), u64::from(i.nFileIndexHigh) << 32 | u64::from(i.nFileIndexLow)))
        }
    }

    /// From now on a program started by this one gets nothing of what this one was given: neither its stdin, stdout and stderr, nor what the shell handed on
    /// beside them, perhaps without knowing. A daemon would keep it open, and whoever reads what `start` says would wait until the daemon ends.
    pub fn hand_on_nothing() {
        const END: usize = 1 << 22; // a million of them; only if one is closed meanwhile is it looked for so far
        let mut left = 0;
        // SAFETY: this process itself, and a place for a number.
        if unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut left) } == 0 {
            left = u32::MAX;
        }
        // Windows gives no list of them, but says how many there are, and numbers them in fours.
        for h in (4..END).step_by(4) {
            if left == 0 {
                break;
            }
            let (h, mut flags) = (h as HANDLE, 0);
            // SAFETY: no memory is touched but the place for the flags; of a number that is none of ours, the call says so. None is closed.
            unsafe {
                if GetHandleInformation(h, &mut flags) != 0 {
                    left -= 1;
                    if flags & HANDLE_FLAG_INHERIT != 0 {
                        SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                    }
                }
            }
        }
    }

    /// `connect` on this socket hears at once that nobody listens there. Windows asks three times otherwise, which takes two seconds. Only for an address of
    /// this machine: from anywhere else, one lost packet would count as a no.
    pub fn ask_once(socket: &impl AsRawSocket) -> Result<()> {
        let once = TCP_INITIAL_RTO_PARAMETERS { Rtt: u16::MAX, MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8 }; // the time as it is
        let mut len = 0;
        // SAFETY: an open socket, a struct that lives until the call is over and its size, a place for a number; nothing goes on after the call.
        let r = unsafe { WSAIoctl(socket.as_raw_socket() as SOCKET, SIO_TCP_INITIAL_RTO, (&raw const once).cast(), size_of_val(&once) as u32, null_mut(), 0, &mut len, null_mut(), None) };
        if r == 0 { Ok(()) } else { Err(Error::last_os_error()) }
    }

    /// The first DNS server that Windows asks itself. It names those with an IPv4 address only.
    pub fn dns_server() -> Result<Option<std::net::Ipv4Addr>> {
        let mut len = 0u32;
        for _ in 0..5 {
            let mut buf = vec![0u64; (len as usize).max(size_of::<FIXED_INFO_W2KSP1>()).div_ceil(8)]; // aligned for its pointers
            len = (buf.len() * 8) as u32;
            // SAFETY: as much room as said. What comes back holds a text that ends with a zero, in a field of 16 bytes.
            let code = unsafe { GetNetworkParams(buf.as_mut_ptr().cast(), &mut len) };
            if code == ERROR_BUFFER_OVERFLOW {
                continue; // it said how much it needs, and a network may come meanwhile
            }
            if code != ERROR_SUCCESS {
                return Err(Error::from_raw_os_error(code as i32));
            }
            // SAFETY: filled in by the call, which said that it went well.
            let first = unsafe { (*buf.as_ptr().cast::<FIXED_INFO_W2KSP1>()).DnsServerList.IpAddress.String };
            let text: String = first.iter().take_while(|&&c| c != 0).map(|&c| char::from(c as u8)).collect();
            return Ok(text.parse().ok().filter(|ip: &std::net::Ipv4Addr| !ip.is_unspecified()));
        }
        Err(Error::other("the list of DNS servers grows faster than it is read"))
    }

    /// From the system: for keys and secrets.
    pub fn random(bytes: &mut [u8]) -> Result<()> {
        getrandom::fill(bytes).map_err(|e| Error::other(e.to_string()))
    }

}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::strangers;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn only_this_user_the_system_and_administrators_are_no_strangers() {
        for (list, who) in [
            // Under the user's own folder, as a real Windows 11 has it: all of it from above.
            ("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-21-1-2-3-1001)", vec![]),
            ("D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", vec![]),
            ("D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;OICIIO;FA;;;CO)(A;;RC;;;OW)", vec![]),
            ("D:P", vec![]),
            ("D:P(D;;FA;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)", vec![]),
            // A new folder on C:\, as there: everybody who is signed in may change it, and users read.
            ("D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)(A;ID;0x1301bf;;;AU)", vec!["BU (0x1200a9)", "AU (0x1301bf)"]),
            ("D:(A;;FR;;;WD)", vec!["WD (FR)"]),
            ("D:(A;;FA;;;S-1-5-21-1-2-3-1002)", vec!["S-1-5-21-1-2-3-1002 (FA)"]),
            ("D:(A;;FA;;;S-1-5-21-1-2-3-10011)", vec!["S-1-5-21-1-2-3-10011 (FA)"]),
            ("D:(A;OICI;FA;;;CO)", vec!["CO (FA)"]),
            ("D:(A;CIOI;FA;;;CO)", vec!["CO (FA)"]),
            ("D:NO_ACCESS_CONTROL", vec!["everybody (it has no list of rights)"]),
        ] {
            assert_eq!(strangers(&format!("O:{ME}{list}"), ME), who, "{list}");
        }
    }

    #[test]
    fn whatever_isnt_understood_is_a_stranger() {
        for sddl in [
            "", "D:P(A;;FA;;;SY)", "O:S-1-5-21-1-2-3-1001", "O:S-1-5-21-1-2-3-1002D:P", "O:D:P",
            "O:S-1-5-21-1-2-3-1001D:(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;SY)", "O:S-1-5-21-1-2-3-1001D:(XA;;FA;;;WD;(@User.a==1))",
            "O:S-1-5-21-1-2-3-1001D:(A;;FA)", "O:S-1-5-21-1-2-3-1001D:(AU;SA;FA;;;WD)",
        ] {
            assert!(!strangers(sddl, ME).is_empty(), "{sddl}");
        }
        assert_eq!(strangers("O:SYD:P(A;;FA;;;)", ME), [" (FA)"], "nobody's name is no friend's");
        for owner in ["SY", "BA", ME] {
            assert!(strangers(&format!("O:{owner}D:P(A;;FA;;;SY)"), ME).is_empty(), "{owner}");
        }
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used)]
mod long {
    #[test]
    fn a_long_path_is_written_as_windows_wants_it_and_a_short_one_is_left_alone() {
        let long = "d".repeat(250);
        let as_text = |p: &str| String::from_utf16(&super::os::wide_path(p.as_ref()).unwrap()).unwrap();
        for (path, written) in [
            (r"C:\a/b".to_string(), r"C:\a/b".to_string()),
            (format!(r"C:\a/{long}\..\{long}"), format!(r"\\?\C:\a\{long}")),
            (format!(r"\\server\share\{long}"), format!(r"\\?\UNC\server\share\{long}")),
            (format!(r"\\?\C:\{long}"), format!(r"\\?\C:\{long}")),
        ] {
            assert_eq!(as_text(&path), written + "\0", "{path}");
        }
        assert!(as_text(&long).starts_with(r"\\?\"), "one that isn't whole is made so");
    }
}
