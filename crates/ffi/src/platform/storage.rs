// SPDX-License-Identifier: Apache-2.0
//! Native fixture storage projection for the imported ck_platform_* ABI.
//! CIU and Rust host compositions own their storage adapters separately.
use canokey_ports::canokey::Record;
use canokey_ports::{Storage, StorageError};

#[cfg(any(
    feature = "storage",
    feature = "oath",
    feature = "openpgp",
    feature = "piv",
    feature = "ctap",
    feature = "ndef"
))]
#[allow(clippy::cast_possible_truncation)]
fn io_count(n: i32, expected: Option<usize>, failure: StorageError) -> Result<usize, StorageError> {
    // The native storage ABI uses signed 32-bit counts, including on 64-bit hosts.
    #[cfg(feature = "storage-fixture")]
    if n == -4 {
        return Err(StorageError::NoSpace);
    }
    match expected {
        Some(count) if n == count as i32 => Ok(count),
        Some(_) => Err(failure),
        None => match n {
            -1 => Err(StorageError::Missing),
            n if n >= 0 => Ok(n as usize),
            _ => Err(failure),
        },
    }
}

#[cfg(any(
    feature = "oath",
    feature = "openpgp",
    feature = "piv",
    feature = "ctap",
    feature = "ndef"
))]
fn stage(op: StageOperation, file: u8, data: *const u8, len: usize) -> Result<(), StorageError> {
    io_count(
        // SAFETY: The stage opcode determines whether the caller supplies live input or the null control sentinel.
        unsafe { ck_platform_stage(op as u8, file, data, len) },
        Some(0),
        StorageError::Uncertain,
    )
    .map(|_| ())
}

#[cfg(any(feature = "openpgp", feature = "piv"))]
#[derive(Clone, Copy)]
#[repr(C)]
struct StoragePart {
    data: *const u8,
    length: usize,
}
#[cfg(any(feature = "openpgp", feature = "piv"))]
unsafe extern "C" {
    #[cfg(not(feature = "storage-fixture"))]
    fn ck_platform_stage_parts(parts: *const StoragePart, count: usize) -> i32;
}

#[cfg(feature = "storage-fixture")]
unsafe extern "C" {
    fn ck_test_storage_bind(record: u8, total: u32) -> i32;
    #[cfg(any(feature = "openpgp", feature = "piv"))]
    fn ck_test_storage_parts(record: u8, parts: *const StoragePart, count: usize) -> i32;
}

/// Native platform capability, created only at the serialized FFI boundary.
/// The marker prevents transferring a borrowed hardware session across threads.
pub struct StorageBackend(core::marker::PhantomData<*mut ()>);

impl StorageBackend {
    /// # Safety
    /// All native platform access, including callbacks and other backend values,
    /// must remain serialized for this value's entire lifetime. Native global
    /// storage, crypto scratch and presence state are not independently locked.
    pub unsafe fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

#[cfg(feature = "storage")]
unsafe extern "C" {
    fn platform_config_page_read(offset: usize, out: *mut u8, len: usize) -> i32;
    fn platform_config_page_write(page: *const u8, len: usize) -> i32;
    fn ck_platform_usage(used: *mut u32, total: *mut u32) -> i32;
    fn ck_platform_size(file: u8) -> i32;
    fn ck_platform_read(file: u8, out: *mut u8, len: usize) -> i32;
    fn ck_platform_write(file: u8, input: *const u8, len: usize) -> i32;
    fn ck_platform_write_at(file: u8, offset: u32, input: *const u8, len: usize) -> i32;
}
#[cfg(any(
    feature = "oath",
    feature = "openpgp",
    feature = "piv",
    feature = "ctap",
    feature = "ndef"
))]
unsafe extern "C" {
    fn ck_platform_stage(operation: u8, file: u8, input: *const u8, len: usize) -> i32;
}
#[cfg(any(
    feature = "oath",
    feature = "openpgp",
    feature = "piv",
    feature = "ctap",
    feature = "ndef"
))]
unsafe extern "C" {
    fn ck_platform_read_at(file: u8, offset: u32, out: *mut u8, len: usize) -> i32;
    fn ck_platform_has_space(bytes: u32, reserve: u32) -> i32;
}

#[cfg(feature = "ndef")]
unsafe extern "C" {
    fn ck_platform_resize(file: u8, length: u32) -> i32;
}

// Stable byte ABI, mirrored in crates/ports/include/native_platform.h.
#[cfg(any(
    feature = "oath",
    feature = "openpgp",
    feature = "piv",
    feature = "ctap",
    feature = "ndef"
))]
#[repr(u8)]
// Variants are gated by platform capabilities and applet features; numeric
// values remain aligned with ck_stage_operation in crates/ports/include/native_platform.h.
enum StageOperation {
    Begin = canokey_ports::contracts::stage_operation::BEGIN,
    Append = canokey_ports::contracts::stage_operation::APPEND,
    Publish = canokey_ports::contracts::stage_operation::PUBLISH,
    Abort = canokey_ports::contracts::stage_operation::ABORT,
    #[cfg(feature = "platform-stage")]
    Remove = canokey_ports::contracts::stage_operation::REMOVE,
    #[cfg(feature = "piv")]
    Rename = canokey_ports::contracts::stage_operation::RENAME,
}
#[cfg(any(feature = "openpgp", feature = "piv"))]
const MAX_STAGE_PARTS: usize = 8; // Native scatter/gather import limit.
// C reads return a byte count, -1 for missing, and other negatives for failure.
// Writes/staging use different success conventions (count vs zero). Failed
// mutations map to Uncertain: a backend error does not prove nothing was written,
// so applets must invalidate cached state rather than retry from assumptions.
impl Storage for StorageBackend {
    #[cfg(any(feature = "openpgp", feature = "piv"))]
    fn stage_parts(&mut self, _record: Record, parts: &[&[u8]]) -> Result<(), StorageError> {
        if parts.len() > MAX_STAGE_PARTS {
            return Err(StorageError::Unavailable);
        }
        let mut native = [StoragePart {
            data: core::ptr::null(),
            length: 0,
        }; MAX_STAGE_PARTS];
        for (out, part) in native.iter_mut().zip(parts) {
            *out = StoragePart {
                data: part.as_ptr(),
                length: part.len(),
            };
        }
        // SAFETY: The descriptors and each borrowed part remain live through the synchronous C call.
        #[cfg(feature = "storage-fixture")]
        let result = unsafe { ck_test_storage_parts(_record.id(), native.as_ptr(), parts.len()) };
        #[cfg(not(feature = "storage-fixture"))]
        // SAFETY: The descriptors and borrowed parts are live for this call.
        let result = unsafe { ck_platform_stage_parts(native.as_ptr(), parts.len()) };
        io_count(result, Some(0), StorageError::Uncertain).map(|_| ())
    }
    #[cfg(all(
        feature = "storage-fixture",
        any(
            feature = "oath",
            feature = "openpgp",
            feature = "piv",
            feature = "ctap",
            feature = "ndef"
        )
    ))]
    fn stage_target(&mut self, record: Record, total: Option<u32>) -> Result<(), StorageError> {
        // SAFETY: The fixture uses the serialized native storage owner.
        let result = unsafe { ck_test_storage_bind(record.id(), total.unwrap_or(u32::MAX)) };
        io_count(result, Some(0), StorageError::Uncertain).map(|_| ())
    }
    fn usage(&mut self) -> Result<(u32, u32), StorageError> {
        #[cfg(feature = "storage")]
        {
            let (mut used, mut total) = (0, 0);
            // SAFETY: The storage ABI writes only to the two live usage counters.
            if unsafe { ck_platform_usage(&mut used, &mut total) } == 0 && used <= total {
                Ok((used, total))
            } else {
                Err(StorageError::Unavailable)
            }
        }
        #[cfg(not(feature = "storage"))]
        {
            Err(StorageError::Unavailable)
        }
    }

    fn config_read(&mut self, offset: usize, bytes: &mut [u8]) -> Result<(), StorageError> {
        #[cfg(feature = "storage")]
        {
            // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
            if unsafe { platform_config_page_read(offset, bytes.as_mut_ptr(), bytes.len()) } == 0 {
                Ok(())
            } else {
                Err(StorageError::Unavailable)
            }
        }
        #[cfg(not(feature = "storage"))]
        {
            let _ = (offset, bytes);
            Err(StorageError::Missing)
        }
    }
    fn config_write(&mut self, bytes: &[u8; 512]) -> Result<(), StorageError> {
        #[cfg(feature = "storage")]
        {
            io_count(
                // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
                unsafe { platform_config_page_write(bytes.as_ptr(), bytes.len()) },
                Some(0),
                StorageError::Uncertain,
            )
            .map(|_| ())
        }
        #[cfg(not(feature = "storage"))]
        {
            let _ = bytes;
            Err(StorageError::Unavailable)
        }
    }
    #[cfg(feature = "ndef")]
    fn resize(&mut self, record: Record, length: u32) -> Result<(), StorageError> {
        io_count(
            // SAFETY: The native storage adapter runs synchronously on the serialized storage owner.
            unsafe { ck_platform_resize(record.id(), length) },
            Some(0),
            StorageError::Uncertain,
        )
        .map(|_| ())
    }
    #[cfg(feature = "platform-stage")]
    fn remove(&mut self, id: Record) -> Result<(), StorageError> {
        stage(StageOperation::Remove, id.id(), core::ptr::null(), 0)
    }
    #[cfg(feature = "piv")]
    fn move_record(&mut self, from: Record, to: Record) -> Result<(), StorageError> {
        stage(StageOperation::Rename, from.id(), &(to.id()), 1)
    }

    #[cfg(any(
        feature = "oath",
        feature = "openpgp",
        feature = "piv",
        feature = "ctap",
        feature = "ndef"
    ))]
    fn stage_begin(&mut self) -> Result<(), StorageError> {
        stage(StageOperation::Begin, 0, core::ptr::null(), 0)
    }
    #[cfg(any(
        feature = "oath",
        feature = "openpgp",
        feature = "piv",
        feature = "ctap",
        feature = "ndef"
    ))]
    fn stage_append(&mut self, b: &[u8]) -> Result<(), StorageError> {
        stage(StageOperation::Append, 0, b.as_ptr(), b.len())
    }
    #[cfg(any(
        feature = "oath",
        feature = "openpgp",
        feature = "piv",
        feature = "ctap",
        feature = "ndef"
    ))]
    fn stage_commit(&mut self, id: Record) -> Result<(), StorageError> {
        stage(StageOperation::Publish, id.id(), core::ptr::null(), 0)
    }
    #[cfg(any(
        feature = "oath",
        feature = "openpgp",
        feature = "piv",
        feature = "ctap",
        feature = "ndef"
    ))]
    fn stage_abort(&mut self) {
        let _ = stage(StageOperation::Abort, 0, core::ptr::null(), 0);
    }

    fn size(&mut self, file: Record) -> Result<u32, StorageError> {
        #[cfg(feature = "storage")]
        {
            io_count(
                // SAFETY: The native storage adapter runs synchronously on the serialized storage owner.
                unsafe { ck_platform_size(file.id()) },
                None,
                StorageError::Unavailable,
            )
            .map(|n| u32::try_from(n).unwrap())
        }
        #[cfg(not(feature = "storage"))]
        {
            let _ = file;
            Err(StorageError::Unavailable)
        }
    }
    #[cfg(any(
        feature = "oath",
        feature = "openpgp",
        feature = "piv",
        feature = "ctap",
        feature = "ndef"
    ))]
    fn read_at(&mut self, file: Record, offset: u32, out: &mut [u8]) -> Result<(), StorageError> {
        io_count(
            // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
            unsafe { ck_platform_read_at(file.id(), offset, out.as_mut_ptr(), out.len()) },
            Some(out.len()),
            StorageError::Unavailable,
        )
        .map(|_| ())
    }
    #[cfg(feature = "ctap")]
    fn read_some_at(
        &mut self,
        file: Record,
        offset: u32,
        out: &mut [u8],
    ) -> Result<usize, StorageError> {
        let n = io_count(
            // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
            unsafe { ck_platform_read_at(file.id(), offset, out.as_mut_ptr(), out.len()) },
            None,
            StorageError::Unavailable,
        )?;
        if n <= out.len() {
            Ok(n)
        } else {
            Err(StorageError::Unavailable)
        }
    }
    #[cfg(feature = "storage")]
    fn replace_at(&mut self, file: Record, offset: u32, input: &[u8]) -> Result<(), StorageError> {
        io_count(
            // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
            unsafe { ck_platform_write_at(file.id(), offset, input.as_ptr(), input.len()) },
            Some(input.len()),
            StorageError::Uncertain,
        )
        .map(|_| ())
    }
    #[cfg(any(
        feature = "oath",
        feature = "openpgp",
        feature = "piv",
        feature = "ctap",
        feature = "ndef"
    ))]
    fn has_space(&mut self, bytes: u32, reserve: u32) -> Result<bool, StorageError> {
        // SAFETY: The native storage adapter runs synchronously on the serialized storage owner.
        match unsafe { ck_platform_has_space(bytes, reserve) } {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(StorageError::Unavailable),
        }
    }

    fn load(&mut self, file: Record, out: &mut [u8]) -> Result<usize, StorageError> {
        #[cfg(feature = "storage")]
        {
            io_count(
                // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
                unsafe { ck_platform_read(file.id(), out.as_mut_ptr(), out.len()) },
                None,
                StorageError::Unavailable,
            )
        }
        #[cfg(not(feature = "storage"))]
        {
            let _ = (file, out);
            Err(StorageError::Unavailable)
        }
    }
    fn replace(&mut self, file: Record, input: &[u8]) -> Result<(), StorageError> {
        #[cfg(feature = "storage")]
        {
            io_count(
                // SAFETY: The synchronous native callback receives the live slice pointer and its matching length.
                unsafe { ck_platform_write(file.id(), input.as_ptr(), input.len()) },
                Some(input.len()),
                StorageError::Uncertain,
            )
            .map(|_| ())
        }
        #[cfg(not(feature = "storage"))]
        {
            let _ = (file, input);
            Err(StorageError::Unavailable)
        }
    }
}
