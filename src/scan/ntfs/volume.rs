//! Windows volume access helpers for the NTFS MFT engine.

use crate::errors::ScanError;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetFileInformationByHandle,
    GetVolumeInformationW, GetVolumePathNameW, ReadFile, BY_HANDLE_FILE_INFORMATION,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

pub const FSCTL_GET_NTFS_VOLUME_DATA: u32 = 0x0009_0064;
pub const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00BB;
pub const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn to_wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

/// Windows NTFS_VOLUME_DATA_BUFFER.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct NtfsVolumeData {
    pub volume_serial_number: i64,
    pub number_sectors: i64,
    pub total_clusters: i64,
    pub free_clusters: i64,
    pub total_reserved: i64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub bytes_per_file_record_segment: u32,
    pub clusters_per_file_record_segment: u32,
    pub mft_valid_data_length: i64,
    pub mft_start_lcn: i64,
    pub mft2_start_lcn: i64,
    pub mft_zone_start: i64,
    pub mft_zone_end: i64,
}

/// READ_USN_JOURNAL_DATA_V0.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct ReadUsnJournalDataV0 {
    pub start_usn: i64,
    pub reason_mask: u32,
    pub return_only_on_close: u32,
    pub timeout: u64,
    pub bytes_to_wait_for: u64,
    pub usn_journal_id: u64,
}

/// USN_JOURNAL_DATA_V0.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct UsnJournalData {
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
}

#[derive(Clone, Debug, Default)]
pub struct VolumeInfo {
    pub drive: String,
    pub filesystem: String,
    pub serial: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub bytes_per_cluster: u32,
    pub bytes_per_sector: u32,
}

/// Returns the volume root path (e.g. "C:\") containing `path`.
pub fn volume_root_for(path: &Path) -> Option<String> {
    let wide = to_wide_path(path);
    let mut buf = vec![0u16; 512];
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..len]).ok()
}

/// "C:\" -> "C:"
pub fn drive_of_root(root: &str) -> String {
    let trimmed = root.trim_end_matches(['\\', '/']);
    trimmed.to_string()
}

pub fn volume_info(root: &str) -> VolumeInfo {
    let wide = to_wide(root);
    let mut info = VolumeInfo {
        drive: drive_of_root(root),
        ..Default::default()
    };
    // Free/total space
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    unsafe {
        if GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_avail, &mut total, &mut free) != 0 {
            info.total_bytes = total;
            info.free_bytes = free;
        }
    }
    // Cluster / sector
    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut free_c = 0u32;
    let mut total_c = 0u32;
    unsafe {
        if GetDiskFreeSpaceW(wide.as_ptr(), &mut spc, &mut bps, &mut free_c, &mut total_c) != 0 {
            info.bytes_per_cluster = spc.saturating_mul(bps);
            info.bytes_per_sector = bps;
        }
    }
    // Volume info
    let mut serial = 0u32;
    let mut fs_buf = vec![0u16; 64];
    unsafe {
        if GetVolumeInformationW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        ) != 0
        {
            info.serial = serial;
            let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
            info.filesystem = String::from_utf16_lossy(&fs_buf[..len]);
        }
    }
    info
}

pub struct VolumeHandle {
    handle: HANDLE,
    pub sector_size: u32,
}

impl VolumeHandle {
    /// Open `\\.\C:` for raw reads. Requires elevation.
    pub fn open(drive: &str, sector_size: u32) -> Result<Self, ScanError> {
        let device = format!("\\\\.\\{}", drive);
        let wide = to_wide(&device);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = last_error();
            return Err(match err {
                5 => ScanError::AccessDenied(format!(
                    "cannot open volume {} (access denied): MFT scanning requires administrator privileges",
                    drive
                )),
                2 | 3 => ScanError::Unsupported(format!("volume {} was not found", drive)),
                _ => ScanError::Io(format!(
                    "failed to open volume {} (Windows error {})",
                    drive, err
                )),
            });
        }
        Ok(VolumeHandle {
            handle,
            sector_size: sector_size.max(512),
        })
    }

    pub fn ntfs_data(&self) -> Result<NtfsVolumeData, ScanError> {
        let mut data = NtfsVolumeData::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                FSCTL_GET_NTFS_VOLUME_DATA,
                std::ptr::null(),
                0,
                &mut data as *mut _ as *mut _,
                std::mem::size_of::<NtfsVolumeData>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = last_error();
            return Err(match err {
                5 => ScanError::AccessDenied(
                    "access denied while querying NTFS volume data (elevation required)".into(),
                ),
                1 => ScanError::Unsupported("volume is not formatted as NTFS".into()),
                _ => ScanError::Io(format!(
                    "FSCTL_GET_NTFS_VOLUME_DATA failed (Windows error {})",
                    err
                )),
            });
        }
        Ok(data)
    }

    /// Query USN journal identity and next USN (used for cache validation).
    pub fn query_usn_journal(&self) -> Option<UsnJournalData> {
        let mut data = UsnJournalData::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                &mut data as *mut _ as *mut _,
                std::mem::size_of::<UsnJournalData>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            None
        } else {
            Some(data)
        }
    }

    /// Read unique changed MFT record numbers from the USN journal starting at `start_usn`.
    /// Returns `None` if the journal cannot be read or more than `max_records` unique records
    /// changed (signaling the caller to fall back to a full `$MFT` scan).
    pub fn read_usn_changes(
        &self,
        journal_id: u64,
        start_usn: i64,
        max_records: usize,
    ) -> Option<(Vec<u64>, i64)> {
        let mut cursor = start_usn;
        let mut changed = std::collections::HashSet::new();
        let mut buf = vec![0u8; 64 * 1024];

        for _ in 0..128 {
            let input = ReadUsnJournalDataV0 {
                start_usn: cursor,
                reason_mask: 0xFFFF_FFFF,
                return_only_on_close: 0,
                timeout: 0,
                bytes_to_wait_for: 0,
                usn_journal_id: journal_id,
            };
            let mut returned = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    self.handle,
                    FSCTL_READ_USN_JOURNAL,
                    &input as *const _ as *const _,
                    std::mem::size_of::<ReadUsnJournalDataV0>() as u32,
                    buf.as_mut_ptr() as *mut _,
                    buf.len() as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || (returned as usize) < 8 {
                return None;
            }
            let next_usn = i64::from_le_bytes(buf[0..8].try_into().ok()?);
            let mut pos = 8usize;
            let end = returned as usize;
            let mut saw_record = false;
            while pos + 60 <= end {
                let rec_len = u32::from_le_bytes(buf[pos..pos + 4].try_into().ok()?) as usize;
                if rec_len < 60 || pos + rec_len > end {
                    break;
                }
                let file_ref = u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().ok()?)
                    & 0x0000_FFFF_FFFF_FFFF;
                changed.insert(file_ref);
                if changed.len() > max_records {
                    return None;
                }
                saw_record = true;
                pos += rec_len;
            }
            if next_usn <= cursor || !saw_record {
                return Some((changed.into_iter().collect(), next_usn.max(cursor)));
            }
            cursor = next_usn;
        }
        None
    }

    /// Read exactly `buf.len()` bytes at a byte offset, satisfying volume sector alignment.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScanError> {
        let sector = self.sector_size.max(512) as u64;
        if buf.is_empty() {
            return Ok(());
        }
        if offset.is_multiple_of(sector) && (buf.len() as u64).is_multiple_of(sector) {
            return self.raw_read(offset, buf);
        }
        let start = offset / sector * sector;
        let end = (offset + buf.len() as u64).div_ceil(sector) * sector;
        let mut tmp = vec![0u8; (end - start) as usize];
        self.raw_read(start, &mut tmp)?;
        let off_in = (offset - start) as usize;
        buf.copy_from_slice(&tmp[off_in..off_in + buf.len()]);
        Ok(())
    }

    fn raw_read(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), ScanError> {
        const MAX_CHUNK: usize = 8 * 1024 * 1024;
        while !buf.is_empty() {
            let take = buf.len().min(MAX_CHUNK);
            let mut got = 0u32;
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.Anonymous.Anonymous.Offset = (offset & 0xFFFF_FFFF) as u32;
            ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    take as u32,
                    &mut got,
                    &mut ov,
                )
            };
            if ok == 0 {
                let err = last_error();
                return Err(ScanError::Io(format!(
                    "ReadFile failed at volume offset {} (Windows error {})",
                    offset, err
                )));
            }
            if got == 0 {
                return Err(ScanError::Io(format!(
                    "unexpected end of volume while reading at offset {}",
                    offset
                )));
            }
            offset += got as u64;
            buf = &mut buf[got as usize..];
        }
        Ok(())
    }
}

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Resolve a path to (MFT record number, volume serial).
pub fn resolve_file_id(path: &Path) -> Result<(u64, u32), ScanError> {
    let wide = to_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = last_error();
        return Err(ScanError::Message(format!(
            "cannot open '{}' (Windows error {})",
            path.display(),
            err
        )));
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        let err = last_error();
        return Err(ScanError::Io(format!(
            "GetFileInformationByHandle failed (Windows error {})",
            err
        )));
    }
    let id = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Ok((id & 0x0000_FFFF_FFFF_FFFF, info.dwVolumeSerialNumber))
}
