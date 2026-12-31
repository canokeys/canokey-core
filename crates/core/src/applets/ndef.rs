// SPDX-License-Identifier: Apache-2.0
//! Type-4 NDEF file policy. Payloads are read/written through bounded caller
//! slices, never buffered as a second maximum-size NDEF object.
use crate::platform_api::Memory as _;
use canokey_protocol::response::StatusWord as Sw;
pub const AID: &[u8] = &[0xd2, 0x76, 0, 0, 0x85, 1, 1];
/// Logical NDEF file size declared by the Capability Container (bytes).
/// Storage keeps only the written prefix: bytes past the stored length read as
/// zero, so a short default message stays inline in LittleFS metadata instead
/// of occupying three 512-byte blocks.
pub const FILE_LIMIT: usize = 1024;
// Stack chunk used to zero-fill a write that starts past the stored prefix.
// Storage writes may not leave gaps; such writes are rare (Type 4 writers
// write sequentially), so a short chunk bounds stack rather than commits.
const GAP_FILL_BYTES: usize = 256;
// ISO 7816-4 instructions used by the Type-4 NDEF application.
const INS_SELECT: u8 = 0xa4;
pub(crate) const INS_READ_BINARY: u8 = 0xb0;
pub(crate) const INS_UPDATE_BINARY: u8 = 0xd6;
pub const DEFAULT_CC: [u8; 15] = [0, 15, 0x20, 4, 0, 4, 0, 4, 6, 0, 1, 4, 0, 0, 0];
const INITIAL: &[u8] = b"\x00\x11\xd1\x01\x0d\x55\x04canokeys.org";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum File {
    Capability,
    Message,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Missing,
    Io,
    NoSpace,
}
#[cfg(feature = "admin")]
pub(crate) enum ConfigurationError {
    Value,
    Persistence,
    NoSpace,
}
#[cfg(feature = "admin")]
impl ConfigurationError {
    fn from_status(status: Sw) -> Self {
        if status == Sw::NOT_ENOUGH_MEMORY {
            Self::NoSpace
        } else {
            Self::Persistence
        }
    }
}
#[cfg(feature = "admin")]
pub(crate) fn reset_persistent(
    p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), ConfigurationError> {
    Ndef::new()
        .install(true, p.storage)
        .map_err(ConfigurationError::from_status)
}
#[cfg(feature = "admin")]
pub(crate) fn configure_read_only(
    value: u8,
    p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
) -> Result<(), ConfigurationError> {
    if value > 1 {
        return Err(ConfigurationError::Value);
    }
    Ndef::new()
        .set_read_only(value, p.storage)
        .map_err(ConfigurationError::from_status)
}
#[cfg(feature = "admin")]
pub(crate) fn configured_read_only(
    p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
) -> bool {
    Ndef::new().read_only(p.storage)
}
/// The platform adapter exposes only byte-file operations. Offset arithmetic,
/// initialization, permissions and cache invalidation remain in this applet.
pub trait Store {
    fn size(&mut self, file: File) -> Result<usize, Failure>;
    fn read(&mut self, file: File, offset: usize, bytes: &mut [u8]) -> Result<(), Failure>;
    fn write(
        &mut self,
        file: File,
        offset: usize,
        bytes: &[u8],
        truncate: bool,
    ) -> Result<(), Failure>;
    fn write_message(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Failure> {
        let mut end = self.size(File::Message)?;
        let zeros = [0; GAP_FILL_BYTES];
        while end < offset {
            let n = (offset - end).min(zeros.len());
            self.write(File::Message, end, &zeros[..n], false)?;
            end += n;
        }
        self.write(File::Message, offset, bytes, false)
    }
}

pub struct Ndef {
    selected: Option<File>,
    cc: [u8; 15],
    valid: bool,
    write_offset: Option<usize>,
}
impl Default for Ndef {
    fn default() -> Self {
        Self::new()
    }
}
impl Ndef {
    pub const fn new() -> Self {
        Self {
            selected: None,
            cc: [0; 15],
            valid: false,
            write_offset: None,
        }
    }
    pub fn poweroff(&mut self) {
        self.selected = None;
        self.write_offset = None;
    }
    pub fn abort_write(&mut self) {
        self.write_offset = None;
    }
    fn cc(&mut self, s: &mut (impl Store + ?Sized)) -> Result<(), Sw> {
        if !self.valid {
            // A failed/short backing read must not expose partially refreshed
            // permission bytes. The Store contract requires an exact read.
            s.read(File::Capability, 0, &mut self.cc)
                .map_err(|_| Sw::UNABLE_TO_PROCESS)?;
            self.valid = true;
        }
        Ok(())
    }
    pub fn install(&mut self, reset: bool, s: &mut (impl Store + ?Sized)) -> Result<(), Sw> {
        self.poweroff();
        self.valid = false;
        if !reset {
            let mut size = |file| match s.size(file) {
                Ok(n) => Ok(Some(n)),
                Err(Failure::Missing) => Ok(None),
                Err(error) => Err(storage_status(error)),
            };
            match (size(File::Capability)?, size(File::Message)?) {
                (Some(n), Some(1..=FILE_LIMIT)) if n == DEFAULT_CC.len() => return self.cc(s),
                (None, None) => s
                    .write(File::Capability, 0, &DEFAULT_CC, true)
                    .map_err(storage_status)?,
                // The two records commit separately. Only finish a default install.
                (Some(n), None) if n == DEFAULT_CC.len() => {
                    self.cc(s)?;
                    if self.cc != DEFAULT_CC {
                        return Err(Sw::UNABLE_TO_PROCESS);
                    }
                }
                _ => return Err(Sw::UNABLE_TO_PROCESS),
            }
        }
        s.write(File::Message, 0, INITIAL, true)
            .map_err(storage_status)?;
        if reset {
            // Replace the old message before granting write access.
            s.write(File::Capability, 0, &DEFAULT_CC, true)
                .map_err(storage_status)?;
        }
        self.cc = DEFAULT_CC;
        self.valid = true;
        Ok(())
    }
    pub fn read_only(&mut self, s: &mut (impl Store + ?Sized)) -> bool {
        self.cc(s).is_err() || self.cc[14] == 0xff
    }
    /// Administrative authorization is checked by the caller.
    pub fn set_read_only(&mut self, value: u8, s: &mut (impl Store + ?Sized)) -> Result<(), Sw> {
        if value > 1 {
            return Err(Sw::WRONG_P1P2);
        }
        self.cc(s)?;
        let permission = if value == 0 { 0 } else { 0xff };
        if self.cc[14] == permission {
            return Ok(());
        }
        if let Err(error) = s.write(File::Capability, 14, &[permission], false) {
            self.valid = error == Failure::NoSpace;
            return Err(storage_status(error));
        }
        self.cc[14] = permission;
        Ok(())
    }
    pub fn select(&mut self, p1: u8, p2: u8, data: &[u8]) -> Result<(), Sw> {
        self.abort_write();
        if p1 == 4 && p2 == 0 {
            return Ok(());
        }
        if p1 != 0 || p2 != 0x0c {
            return Err(Sw::WRONG_P1P2);
        }
        if data.len() < 2 {
            return Err(Sw::WRONG_LENGTH);
        }
        self.selected = Some(match &data[..2] {
            [0xe1, 3] => File::Capability,
            [0, 1] => File::Message,
            _ => return Err(Sw::FILE_NOT_FOUND),
        });
        Ok(())
    }
    pub fn check_read(
        &mut self,
        offset: usize,
        length: usize,
        s: &mut (impl Store + ?Sized),
    ) -> Result<(), Sw> {
        self.abort_write();
        if offset > FILE_LIMIT || length > FILE_LIMIT {
            return Err(Sw::WRONG_LENGTH);
        }
        let file = self.selected.ok_or(Sw::CONDITIONS_NOT_SATISFIED)?;
        self.cc(s)?;
        let limit = if file == File::Capability {
            15
        } else {
            if self.cc[13] != 0 {
                return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
            }
            FILE_LIMIT
        };
        if offset > limit || length > limit - offset {
            return Err(Sw::WRONG_LENGTH);
        }
        Ok(())
    }
    /// Pull-based response chunks use the same selected file, with no retained
    /// file cache/handle across transport or crypto callbacks.
    pub fn read(
        &mut self,
        offset: usize,
        out: &mut [u8],
        s: &mut (impl Store + ?Sized),
    ) -> Result<(), Sw> {
        self.check_read(offset, out.len(), s)?;
        if self.selected == Some(File::Capability) {
            out.copy_from_slice(&self.cc[offset..offset + out.len()]);
            Ok(())
        } else {
            let stored = s
                .size(File::Message)
                .map_err(|_| Sw::UNABLE_TO_PROCESS)?
                .saturating_sub(offset)
                .min(out.len());
            let (head, tail) = out.split_at_mut(stored);
            tail.fill(0);
            if head.is_empty() {
                return Ok(());
            }
            s.read(File::Message, offset, head)
                .map_err(|_| Sw::UNABLE_TO_PROCESS)
        }
    }
    pub fn update(
        &mut self,
        offset: usize,
        data: &[u8],
        chained: bool,
        s: &mut (impl Store + ?Sized),
    ) -> Result<(), Sw> {
        if offset > FILE_LIMIT || data.len() > FILE_LIMIT {
            self.abort_write();
            return Err(Sw::WRONG_LENGTH);
        }
        if self.selected != Some(File::Message) {
            self.abort_write();
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        self.cc(s)?;
        if self.cc[14] != 0 {
            return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        let offset = self.write_offset.unwrap_or(offset);
        if data.len() > FILE_LIMIT - offset {
            self.abort_write();
            return Err(Sw::WRONG_LENGTH);
        }
        // Do not retain a continuation after an uncertain persistence result.
        self.write_offset = None;
        s.write_message(offset, data).map_err(storage_status)?;
        if chained {
            self.write_offset = Some(offset + data.len());
        }
        Ok(())
    }
}

fn record(file: File) -> crate::platform_api::Record {
    match file {
        File::Capability => crate::platform_api::Record::NdefCapability,
        File::Message => crate::platform_api::Record::NdefMessage,
    }
}
fn storage_status(error: Failure) -> Sw {
    if error == Failure::NoSpace {
        Sw::NOT_ENOUGH_MEMORY
    } else {
        Sw::UNABLE_TO_PROCESS
    }
}
fn failure(error: crate::platform_api::StorageError) -> Failure {
    match error {
        crate::platform_api::StorageError::Missing => Failure::Missing,
        crate::platform_api::StorageError::NoSpace => Failure::NoSpace,
        _ => Failure::Io,
    }
}
impl<T: crate::platform_api::Storage + ?Sized> Store for T {
    fn write_message(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Failure> {
        self.replace_ndef_at(offset as u32, bytes).map_err(failure)
    }
    fn size(&mut self, file: File) -> Result<usize, Failure> {
        crate::platform_api::Storage::size(self, record(file))
            .map(|n| n as usize)
            .map_err(failure)
    }
    fn read(&mut self, file: File, offset: usize, bytes: &mut [u8]) -> Result<(), Failure> {
        self.read_at(
            record(file),
            u32::try_from(offset).map_err(|_| Failure::Io)?,
            bytes,
        )
        .map_err(failure)
    }
    fn write(
        &mut self,
        file: File,
        offset: usize,
        bytes: &[u8],
        truncate: bool,
    ) -> Result<(), Failure> {
        if truncate {
            if offset != 0 {
                return Err(Failure::Io);
            }
            self.replace(record(file), bytes).map_err(failure)
        } else {
            self.replace_at(
                record(file),
                u32::try_from(offset).map_err(|_| Failure::Io)?,
                bytes,
            )
            .map_err(failure)
        }
    }
}

/// Retains file/response controls only. Inline command bytes borrow the shared
/// classic workspace until the complete APDU frame has been validated.
pub struct Applet {
    file: Ndef,
    used: usize,
    header: canokey_protocol::apdu::Header,
    response_offset: usize,
    response_length: usize,
}
impl Default for Applet {
    fn default() -> Self {
        Self::new()
    }
}
impl Applet {
    pub const fn new() -> Self {
        Self {
            file: Ndef::new(),
            used: 0,
            header: canokey_protocol::apdu::Header {
                cla: 0,
                ins: 0,
                p1: 0,
                p2: 0,
            },
            response_offset: 0,
            response_length: 0,
        }
    }
    pub fn install(
        reset: bool,
        p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        Ndef::new().install(reset, p.storage)
    }
    pub fn cancel(
        &mut self,
        w: &mut crate::runtime::workspace::Workspace<'_>,
        memory: &(impl crate::platform_api::Memory + ?Sized),
    ) {
        memory.wipe(w.input);
        self.used = 0;
        self.file.abort_write();
    }
    pub fn begin(
        &mut self,
        h: canokey_protocol::apdu::Header,
        w: &mut crate::runtime::workspace::Workspace<'_>,
        memory: &(impl crate::platform_api::Memory + ?Sized),
    ) -> Result<(), Sw> {
        self.cancel(w, memory);
        self.header = h;
        if !matches!(h.ins, INS_SELECT | INS_READ_BINARY | INS_UPDATE_BINARY) {
            return Err(Sw::INS_NOT_SUPPORTED);
        }
        Ok(())
    }
    pub fn consume(
        &mut self,
        bytes: &[u8],
        w: &mut crate::runtime::workspace::Workspace<'_>,
    ) -> Result<(), Sw> {
        let cap = w.input.len();
        crate::applets::append_bounded(&mut self.used, w.input, cap, bytes)
            .ok_or(Sw::WRONG_LENGTH)?;
        Ok(())
    }
    pub fn end_frame(
        &mut self,
        last: bool,
        w: &mut crate::runtime::workspace::Workspace<'_>,
        p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(), Sw> {
        if self.header.ins == INS_UPDATE_BINARY {
            let offset = u16::from_be_bytes([self.header.p1, self.header.p2]) as usize;
            let result = self
                .file
                .update(offset, &w.input[..self.used], !last, p.storage);
            p.memory.wipe(w.input);
            self.used = 0;
            result
        } else {
            Ok(())
        }
    }
    pub fn finish(
        &mut self,
        le: u32,
        w: &mut crate::runtime::workspace::Workspace<'_>,
        p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<(u32, Sw), Sw> {
        match self.header.ins {
            INS_SELECT => {
                self.file
                    .select(self.header.p1, self.header.p2, &w.input[..self.used])?;
                Ok((0, Sw::SUCCESS))
            }
            INS_READ_BINARY => {
                let offset = u16::from_be_bytes([self.header.p1, self.header.p2]) as usize;
                self.file.check_read(offset, le as usize, p.storage)?;
                self.response_offset = offset;
                self.response_length = le as usize;
                Ok((le, Sw::SUCCESS))
            }
            INS_UPDATE_BINARY => Ok((0, Sw::SUCCESS)),
            _ => Err(Sw::INS_NOT_SUPPORTED),
        }
    }
    pub fn read(
        &mut self,
        offset: usize,
        out: &mut [u8],
        p: &mut crate::Platform<'_, impl crate::platform_api::Backends>,
    ) -> Result<usize, Sw> {
        if !canokey_protocol::response::checked_window(offset, out.len(), self.response_length) {
            return Err(Sw::WRONG_LENGTH);
        }
        self.file
            .read(self.response_offset + offset, out, p.storage)?;
        Ok(out.len())
    }
    pub fn close(&mut self) {
        self.response_length = 0;
    }
}
