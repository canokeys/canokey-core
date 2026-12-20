// SPDX-License-Identifier: Apache-2.0
//! Native-endian platform page ABI, matching the existing 512-byte config page.
//! The loader owns bytes 0..4. Only explicit boot handoffs change them.
use crate::platform_api::{Storage, StorageError};
use canokey_platform_api::Device as _;
pub const INITIALIZED: u32 = 1;
pub const NFC: u32 = 1 << 1;
pub const LED: u32 = 1 << 2;
pub const NDEF: u32 = 1 << 3;
pub const WEBUSB: u32 = 1 << 4;
pub const SERIAL_VALID: u32 = 1 << 5;
pub const PASS: u32 = 1 << 7;
pub const OPENPGP_USB: u32 = 1 << 8;
pub const OPENPGP_NFC: u32 = 1 << 9;
pub const PIV_USB: u32 = 1 << 10;
pub const PIV_NFC: u32 = 1 << 11;
pub const WEBAUTHN: u32 = 1 << 12;
pub const FEATURE_SHIFT: u32 = 7;
pub const FEATURE_MASK: u8 = 0x3f;
pub const FEATURES: u32 = (FEATURE_MASK as u32) << FEATURE_SHIFT;
pub const ADMIN_FLAGS: u32 = LED | NDEF | WEBUSB | FEATURES;
pub const DEFAULT_FLAGS: u32 = NFC | ADMIN_FLAGS;
// Native-endian config ABI: loader[4], CKCF magic, version/header length,
// page length, flags, serial, keymap header; table at 32; CRC at page end.
const MAGIC: u32 = 0x434b4346; // ASCII "CKCF", stored in native endian.
const CRC_POLYNOMIAL: u32 = 0xedb8_8320; // Reflected CRC-32/ISO-HDLC, no final XOR.
const PAGE_BYTES: usize = 512;
const MAGIC_OFFSET: usize = 4;
const VERSION_OFFSET: usize = 8;
// Version and header length followed by the native-endian page size.
const PAGE_DESCRIPTOR: [u8; 4] = {
    let [a, b] = (PAGE_BYTES as u16).to_ne_bytes();
    [FORMAT_VERSION, HEADER_BYTES, a, b]
};
const FLAGS_OFFSET: usize = 12;
const SERIAL_OFFSET: usize = 16;
pub const SERIAL_BYTES: usize = 4;
const KEYMAP_HEADER_OFFSET: usize = SERIAL_OFFSET + SERIAL_BYTES;
const KEYMAP_HEADER_END: usize = KEYMAP_HEADER_OFFSET + DEFAULT_KEYMAP_HEADER.len();
const KEYMAP_OFFSET: usize = HEADER_BYTES as usize;
const CRC_OFFSET: usize = PAGE_BYTES - core::mem::size_of::<u32>();
const FORMAT_VERSION: u8 = 0x01;
const HEADER_BYTES: u8 = 32;
const KEYMAP_ENTRY_BYTES: u8 = 2;
const KEYMAP_ENTRY_COUNT: u8 = 128;
pub const KEYMAP_BYTES: usize = KEYMAP_ENTRY_COUNT as usize * KEYMAP_ENTRY_BYTES as usize;
const KEYMAP_END: usize = KEYMAP_OFFSET + KEYMAP_BYTES;
// US layout, entry width, first ASCII code and entry count.
const DEFAULT_KEYMAP_HEADER: [u8; 4] = [0x00, KEYMAP_ENTRY_BYTES, 0x00, KEYMAP_ENTRY_COUNT];
fn keymap_header(layout: u8) -> [u8; 4] {
    let mut header = DEFAULT_KEYMAP_HEADER;
    header[0] = layout;
    header
}
#[repr(align(4))]
struct Page([u8; PAGE_BYTES]);
fn word(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes.try_into().unwrap())
}
#[inline(never)]
fn crc(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (CRC_POLYNOMIAL & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}
impl Page {
    fn flags(&self) -> u32 {
        word(&self.0[FLAGS_OFFSET..SERIAL_OFFSET])
    }
    fn valid(&self) -> bool {
        word(&self.0[MAGIC_OFFSET..VERSION_OFFSET]) == MAGIC
            && self.0[VERSION_OFFSET..FLAGS_OFFSET] == PAGE_DESCRIPTOR
            && word(&self.0[CRC_OFFSET..]) == crc(&self.0[MAGIC_OFFSET..CRC_OFFSET])
    }
    fn seal(&mut self) {
        let sum = crc(&self.0[MAGIC_OFFSET..CRC_OFFSET]);
        self.0[CRC_OFFSET..].copy_from_slice(&sum.to_ne_bytes());
    }
    #[inline(never)]
    fn defaults(&mut self) {
        self.0[MAGIC_OFFSET..].fill(0xff);
        self.0[MAGIC_OFFSET..VERSION_OFFSET].copy_from_slice(&MAGIC.to_ne_bytes());
        self.0[VERSION_OFFSET..FLAGS_OFFSET].copy_from_slice(&PAGE_DESCRIPTOR);
        self.0[FLAGS_OFFSET..SERIAL_OFFSET].copy_from_slice(&DEFAULT_FLAGS.to_ne_bytes());
        self.0[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET].fill(0);
        self.0[KEYMAP_HEADER_OFFSET..KEYMAP_HEADER_END].copy_from_slice(&DEFAULT_KEYMAP_HEADER);
        self.0[KEYMAP_OFFSET..KEYMAP_END].fill(0);
        // Read-only defaults need no checksum; commit seals after all edits.
    }
    // Compare directly against Flash in small windows. Only the target
    // needs a full aligned page, including when verifying a write.
    #[inline(never)]
    fn matches(&self, s: &mut (impl Storage + ?Sized)) -> Result<bool, StorageError> {
        const WINDOW: usize = 64;
        const _: () = assert!(PAGE_BYTES.is_multiple_of(WINDOW));
        let mut actual = [0; WINDOW];
        for (i, expected) in self.0.as_chunks::<WINDOW>().0.iter().enumerate() {
            s.config_read(i * WINDOW, &mut actual)?;
            if expected != &actual {
                return Ok(false);
            }
        }
        Ok(true)
    }
    #[inline(never)]
    fn commit(&mut self, s: &mut (impl Storage + ?Sized), flags: u32) -> Result<(), StorageError> {
        self.0[FLAGS_OFFSET..SERIAL_OFFSET].copy_from_slice(&flags.to_ne_bytes());
        self.seal();
        match s.config_read(0, &mut self.0[..MAGIC_OFFSET]) {
            Ok(()) if self.matches(s)? => return Ok(()),
            Ok(()) => (),
            Err(StorageError::Missing) => self.0[..MAGIC_OFFSET].fill(0xff),
            Err(e) => return Err(e),
        }
        s.config_write(&self.0)?;
        if !self.matches(s)? {
            return Err(StorageError::Uncertain);
        }
        Ok(())
    }
    #[inline(never)]
    fn load(&mut self, s: &mut (impl Storage + ?Sized), repair: bool) -> Result<(), StorageError> {
        match s.config_read(0, &mut self.0) {
            Ok(()) if self.valid() => return Ok(()),
            Ok(()) if repair || self.0[MAGIC_OFFSET..].iter().all(|&b| b == 0xff) => (),
            Err(StorageError::Missing) => (),
            _ => return Err(StorageError::Unavailable),
        }
        self.defaults();
        Ok(())
    }
}
/// No cached permissions: an uncertain write is reloaded by the next caller.
/// The frame ends before applet execution and never spans a crypto operation.
#[inline(never)]
pub fn flags(s: &mut (impl Storage + ?Sized)) -> Result<u32, StorageError> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, false)?;
    Ok(page.flags())
}
#[inline(never)]
pub fn update(s: &mut (impl Storage + ?Sized), mask: u32, value: u32) -> Result<(), StorageError> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, true)?;
    page.commit(s, (page.flags() & !mask) | (value & mask))
}
#[inline(never)]
pub fn enabled(s: &mut (impl Storage + ?Sized), mask: u32) -> bool {
    flags(s).is_ok_and(|flags| flags & mask != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform_api::{Record, Storage};
    struct Disk {
        page: [u8; PAGE_BYTES],
        read_error: bool,
        write_error: bool,
        drop_write: bool,
        writes: usize,
        loader: Option<[u8; 4]>,
    }
    impl Disk {
        fn new() -> Self {
            Self {
                page: [0xff; PAGE_BYTES],
                read_error: false,
                write_error: false,
                drop_write: false,
                writes: 0,
                loader: None,
            }
        }
    }
    impl Storage for Disk {
        fn load(&mut self, _: Record, _: &mut [u8]) -> Result<usize, StorageError> {
            unreachable!()
        }
        fn replace(&mut self, _: Record, _: &[u8]) -> Result<(), StorageError> {
            unreachable!()
        }
        fn config_read(&mut self, off: usize, out: &mut [u8]) -> Result<(), StorageError> {
            if self.read_error {
                return Err(StorageError::Unavailable);
            }
            if let Some(loader) = self.loader {
                self.page[..MAGIC_OFFSET].copy_from_slice(&loader);
            }
            out.copy_from_slice(&self.page[off..off + out.len()]);
            Ok(())
        }
        fn config_write(&mut self, page: &[u8; PAGE_BYTES]) -> Result<(), StorageError> {
            assert_eq!(page.as_ptr() as usize % 4, 0);
            self.writes += 1;
            if !self.drop_write {
                self.page = *page;
            }
            if self.write_error {
                Err(StorageError::Uncertain)
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn identical_updates_skip_writes_but_defaults_and_repairs_are_persisted() {
        let mut disk = Disk::new();
        update(&mut disk, LED, LED).unwrap();
        assert_eq!(disk.writes, 1, "erased pages must receive defaults");
        disk.write_error = true;
        update(&mut disk, LED, LED).unwrap();
        assert_eq!(disk.writes, 1);
        disk.write_error = false;
        disk.page[CRC_OFFSET] ^= 1;
        update(&mut disk, LED, LED).unwrap();
        assert_eq!(disk.writes, 2, "repair cannot be skipped");
        assert!(Page(disk.page).valid());
        write_keymap(&mut disk, 0, None).unwrap();
        assert_eq!(disk.writes, 2);
        let table = [7; 256];
        write_keymap(&mut disk, 17, Some(&table)).unwrap();
        assert_eq!(disk.writes, 3);
        write_keymap(&mut disk, 17, Some(&table)).unwrap();
        assert_eq!(disk.writes, 3);
        disk.page[CRC_OFFSET] ^= 1;
        write_keymap(&mut disk, 0, None).unwrap();
        assert_eq!(disk.writes, 4);
        assert!(Page(disk.page).valid());
        disk.read_error = true;
        assert!(update(&mut disk, LED, LED).is_err());
        assert!(write_keymap(&mut disk, 0, None).is_err());
    }
    #[test]
    fn keymap_skip_requires_matching_flags_and_header() {
        let mut disk = Disk::new();
        let table = [0; 256];
        write_keymap(&mut disk, 17, Some(&table)).unwrap();
        let canonical = disk.page;
        for offset in KEYMAP_HEADER_OFFSET..KEYMAP_HEADER_END {
            let mut page = Page(canonical);
            page.0[offset] ^= 1;
            page.seal();
            disk.page = page.0;
            let writes = disk.writes;
            write_keymap(&mut disk, 17, Some(&table)).unwrap();
            assert_eq!(disk.writes, writes + 1);
            assert_eq!(disk.page, canonical);
        }
        let mut page = Page(canonical);
        let flags = word(&page.0[FLAGS_OFFSET..SERIAL_OFFSET]) & !KEYMAP_VALID;
        page.0[FLAGS_OFFSET..SERIAL_OFFSET].copy_from_slice(&flags.to_ne_bytes());
        page.seal();
        disk.page = page.0;
        let writes = disk.writes;
        write_keymap(&mut disk, 17, Some(&table)).unwrap();
        assert_eq!(disk.writes, writes + 1);
        assert_eq!(disk.page, canonical);
        // A zero-valued custom map still differs from no custom map.
        write_keymap(&mut disk, 17, None).unwrap();
        assert_eq!(disk.writes, writes + 2);
        assert_eq!(
            word(&disk.page[FLAGS_OFFSET..SERIAL_OFFSET]) & KEYMAP_VALID,
            0
        );
        write_keymap(&mut disk, 17, None).unwrap();
        assert_eq!(disk.writes, writes + 2);
        // Disabled but stale bytes must be cleared, even with a valid CRC.
        let mut page = Page(disk.page);
        page.0[KEYMAP_OFFSET] = 1;
        page.seal();
        disk.page = page.0;
        write_keymap(&mut disk, 17, None).unwrap();
        assert_eq!(disk.writes, writes + 3);
        assert!(disk.page[KEYMAP_OFFSET..KEYMAP_END].iter().all(|&b| b == 0));
        assert!(Page(disk.page).valid());
    }
    #[test]
    fn ckcf_crc_defaults_and_selective_update_preserve_all_other_fields() {
        assert_eq!(crc(b"123456789"), 0x340bc6d9);
        let mut disk = Disk::new();
        assert_eq!(flags(&mut disk).unwrap(), DEFAULT_FLAGS);
        assert_eq!(disk.writes, 0); // Reading unprovisioned data never programs Flash.
        update(&mut disk, NFC, 0).unwrap();
        let mut page = Page(disk.page);
        assert!(page.valid());
        page.0[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET].copy_from_slice(&[1, 2, 3, 4]);
        page.0[KEYMAP_OFFSET..KEYMAP_END].fill(0x52);
        page.0[288..293].copy_from_slice(&[0x71, 3, 0x18, 0x19, 0x20]);
        page.seal();
        disk.page = page.0;
        let before = disk.page;
        disk.loader = Some([0x12, 0x34, 0x56, 0x78]);
        update(&mut disk, FEATURES, OPENPGP_NFC | PIV_USB).unwrap();
        assert_eq!(&disk.page[..MAGIC_OFFSET], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&disk.page[4..12], &before[4..12]);
        assert_eq!(&disk.page[16..508], &before[16..508]);
        assert_eq!(
            flags(&mut disk).unwrap(),
            LED | NDEF | WEBUSB | OPENPGP_NFC | PIV_USB
        );
        assert!(Page(disk.page).valid());
    }
    #[test]
    fn admin_flags_preserve_initialization_nfc_and_identity() {
        let mut disk = Disk::new();
        write_serial(&mut disk, &[0xa1, 0xb2, 0xc3, 0xd4]).unwrap();
        update(&mut disk, INITIALIZED | NFC, INITIALIZED).unwrap();
        let before = disk.page;
        let selected = LED | WEBUSB | OPENPGP_USB | PIV_USB | WEBAUTHN;
        update(&mut disk, ADMIN_FLAGS, selected).unwrap();
        assert_eq!(
            flags(&mut disk).unwrap(),
            selected | INITIALIZED | SERIAL_VALID
        );
        assert_eq!(serial(&mut disk), [0xa1, 0xb2, 0xc3, 0xd4]);
        assert_eq!(&disk.page[..12], &before[..12]);
        assert_eq!(&disk.page[16..508], &before[16..508]);
        assert!(Page(disk.page).valid());
    }
    #[test]
    fn recovery_preserves_raw_metadata_or_explicitly_erases_it() {
        let mut disk = Disk::new();
        write_serial(&mut disk, &[1, 2, 3, 4]).unwrap();
        disk.page[400] = 0x42; // Preserve even invalid CRC bytes on handoff.
        let original = disk.page;
        recovery(&mut disk, 0xb639a527, false).unwrap();
        assert_eq!(&disk.page[..MAGIC_OFFSET], &0xb639a527u32.to_ne_bytes());
        assert_eq!(&disk.page[MAGIC_OFFSET..], &original[MAGIC_OFFSET..]);
        disk.read_error = true;
        assert!(recovery(&mut disk, 0, false).is_err());
        recovery(&mut disk, 0xb639a527, true).unwrap();
        assert!(disk.page[MAGIC_OFFSET..].iter().all(|b| *b == 0xff));
        disk.write_error = true;
        assert!(recovery(&mut disk, 0, true).is_err());
    }
    #[test]
    fn keyboard_table_preserves_identity_and_explicit_zero_usage() {
        let mut disk = Disk::new();
        write_serial(&mut disk, &[1, 2, 3, 4]).unwrap();
        assert_eq!(keyboard_usage(&mut disk, b'A'), Some((2, 4)));
        let mut table = [0; 256];
        table[130..132].copy_from_slice(&[0x40, 0x1d]);
        write_keymap(&mut disk, 17, Some(&table)).unwrap();
        assert_eq!(serial(&mut disk), [1, 2, 3, 4]);
        assert_eq!(
            &disk.page[KEYMAP_HEADER_OFFSET..KEYMAP_HEADER_END],
            &[17, 2, 0, 128]
        );
        assert_eq!(keyboard_usage(&mut disk, b'A'), Some((0x40, 0x1d)));
        assert_eq!(keyboard_usage(&mut disk, b'B'), None);
        let mut read = [0; 256];
        assert_eq!(read_keymap(&mut disk, &mut read).unwrap(), 17);
        assert_eq!(read, table);
        write_keymap(&mut disk, 0, None).unwrap();
        assert!(matches!(
            read_keymap(&mut disk, &mut read),
            Err(StorageError::Missing)
        ));
        assert_eq!(keyboard_usage(&mut disk, b'A'), Some((2, 4)));
        assert_eq!(serial(&mut disk), [1, 2, 3, 4]);
    }
    #[test]
    fn identity_matches_ckcf_offsets_crc_and_write_once_contract() {
        let mut disk = Disk::new();
        assert_eq!(serial(&mut disk), [0; 4]);
        assert_eq!(disk.writes, 0);
        write_serial(&mut disk, &[0x12, 0x34, 0x56, 0x78]).unwrap();
        assert_eq!(
            &disk.page[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET],
            &[0x12, 0x34, 0x56, 0x78]
        );
        assert_ne!(
            word(&disk.page[FLAGS_OFFSET..SERIAL_OFFSET]) & SERIAL_VALID,
            0
        );
        assert_eq!(serial(&mut disk), [0x12, 0x34, 0x56, 0x78]);
        let writes = disk.writes;
        assert!(write_serial(&mut disk, &[1, 2, 3, 4]).is_err());
        assert_eq!(disk.writes, writes);
        disk.page[0] ^= 1;
        assert_eq!(serial(&mut disk), [0x12, 0x34, 0x56, 0x78]);
        disk.page[SERIAL_OFFSET] ^= 1;
        assert_eq!(serial(&mut disk), [0; 4]);
        disk.page[SERIAL_OFFSET] ^= 1;
        disk.read_error = true;
        assert_eq!(serial(&mut disk), [0; 4]);
        disk.read_error = false;
        update(&mut disk, SERIAL_VALID, 0).unwrap();
        assert_eq!(serial(&mut disk), [0; 4]);
    }
    #[test]
    fn read_failures_deny_access_and_uncertain_updates_reload_actual_storage() {
        let mut disk = Disk::new();
        disk.drop_write = true;
        assert_eq!(
            update(&mut disk, INITIALIZED, INITIALIZED),
            Err(StorageError::Uncertain)
        );
        assert!(!enabled(&mut disk, INITIALIZED));
        disk.drop_write = false;
        disk.writes = 0;
        disk.read_error = true;
        assert!(!enabled(&mut disk, NFC));
        assert!(update(&mut disk, NFC, 0).is_err());
        assert_eq!(disk.writes, 0);
        disk.read_error = false;
        disk.write_error = true;
        assert!(matches!(
            update(&mut disk, NFC, 0),
            Err(StorageError::Uncertain)
        ));
        assert!(!enabled(&mut disk, NFC));
        disk.page[CRC_OFFSET] ^= 1; // Torn/uncertain write cannot silently enable defaults.
        assert!(!enabled(&mut disk, NFC));
        assert!(!enabled(&mut disk, WEBAUTHN));
        disk.write_error = false;
        update(&mut disk, NFC, NFC).unwrap();
        assert!(enabled(&mut disk, NFC));
    }
}

// Record 0x6F is the sole authorization to resume. Four serial bytes,
// one validity byte (0 or 1), then the native-endian CKCF CRC of those bytes.
// A programmed all-zero serial is distinct from an unpersonalized device.
#[cfg(feature = "admin")]
const IDENTITY_BYTES: usize = SERIAL_BYTES + 1;
#[cfg(feature = "admin")]
const RESET_BYTES: usize = IDENTITY_BYTES + size_of::<u32>();
#[cfg(feature = "admin")]
pub struct ResetIdentity([u8; IDENTITY_BYTES]);

#[cfg(feature = "admin")]
#[inline(never)]
pub(crate) fn begin_reset(s: &mut (impl Storage + ?Sized)) -> Result<(), StorageError> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, false)?;
    let mut record = [0; RESET_BYTES];
    if page.flags() & SERIAL_VALID != 0 {
        record[..SERIAL_BYTES].copy_from_slice(&page.0[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET]);
        record[SERIAL_BYTES] = 1;
    }
    let sum = crc(&record[..IDENTITY_BYTES]);
    record[IDENTITY_BYTES..].copy_from_slice(&sum.to_ne_bytes());
    s.replace(crate::platform_api::Record::FactoryReset, &record)
}

#[cfg(feature = "admin")]
#[inline(never)]
pub fn pending_reset(
    s: &mut (impl Storage + ?Sized),
) -> Result<Option<ResetIdentity>, StorageError> {
    let mut record = [0; RESET_BYTES];
    match s.load(crate::platform_api::Record::FactoryReset, &mut record) {
        Err(StorageError::Missing) => Ok(None),
        Ok(RESET_BYTES)
            if record[SERIAL_BYTES] <= 1
                && word(&record[IDENTITY_BYTES..]) == crc(&record[..IDENTITY_BYTES]) =>
        {
            Ok(Some(ResetIdentity(
                record[..IDENTITY_BYTES].try_into().unwrap(),
            )))
        }
        _ => Err(StorageError::Unavailable),
    }
}

#[cfg(feature = "admin")]
impl ResetIdentity {
    #[inline(never)]
    pub(crate) fn restore(self, s: &mut (impl Storage + ?Sized)) -> Result<(), StorageError> {
        let mut page = Page([0; PAGE_BYTES]);
        page.defaults();
        let mut flags = DEFAULT_FLAGS | INITIALIZED;
        if self.0[SERIAL_BYTES] != 0 {
            page.0[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET].copy_from_slice(&self.0[..SERIAL_BYTES]);
            flags |= SERIAL_VALID;
        }
        page.commit(s, flags)
    }
}

/// Notification only touches disjoint device state after the page borrow ends.
pub fn notify(p: &mut crate::Platform<'_, impl crate::platform_api::Backends>) {
    let flags = flags(p.storage).unwrap_or(0);
    p.device.configuration_changed(flags);
}

/// Read-only identity access. Invalid/unprovisioned pages return the legacy
/// zero identity; never initialize Flash to answer a serial-number query.
#[inline(never)]
pub fn serial(s: &mut (impl Storage + ?Sized)) -> [u8; SERIAL_BYTES] {
    let mut page = Page([0; PAGE_BYTES]);
    match page.load(s, false) {
        Ok(()) if page.flags() & SERIAL_VALID != 0 => page.0[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET]
            .try_into()
            .unwrap(),
        _ => [0; SERIAL_BYTES],
    }
}
#[inline(never)]
pub fn write_serial(
    s: &mut (impl Storage + ?Sized),
    serial: &[u8; SERIAL_BYTES],
) -> Result<(), StorageError> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, true)?;
    if page.flags() & SERIAL_VALID != 0 {
        return Err(StorageError::Unavailable);
    }
    page.0[SERIAL_OFFSET..KEYMAP_HEADER_OFFSET].copy_from_slice(serial);
    page.commit(s, page.flags() | SERIAL_VALID)
}

const KEYMAP_VALID: u32 = 1 << 6;
impl Page {
    fn has_keymap(&self) -> bool {
        self.flags() & KEYMAP_VALID != 0
            && self.0[KEYMAP_HEADER_OFFSET + 1..KEYMAP_HEADER_END] == DEFAULT_KEYMAP_HEADER[1..]
    }
}
/// Update the keymap without changing the serial or unrelated flags.
#[inline(never)]
pub fn write_keymap(
    s: &mut (impl Storage + ?Sized),
    layout: u8,
    table: Option<&[u8; KEYMAP_BYTES]>,
) -> Result<(), StorageError> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, true)?;
    page.0[KEYMAP_HEADER_OFFSET..KEYMAP_HEADER_END].copy_from_slice(&keymap_header(layout));
    let mut flags = page.flags() & !KEYMAP_VALID;
    if let Some(table) = table {
        page.0[KEYMAP_OFFSET..KEYMAP_END].copy_from_slice(table);
        flags |= KEYMAP_VALID;
    } else {
        page.0[KEYMAP_OFFSET..KEYMAP_END].fill(0);
    }
    page.commit(s, flags)
}
#[inline(never)]
pub fn read_keymap(
    s: &mut (impl Storage + ?Sized),
    table: &mut [u8; KEYMAP_BYTES],
) -> Result<u8, StorageError> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, false)?;
    if !page.has_keymap() {
        return Err(StorageError::Missing);
    }
    table.copy_from_slice(&page.0[KEYMAP_OFFSET..KEYMAP_END]);
    Ok(page.0[KEYMAP_HEADER_OFFSET])
}
/// A stored zero usage suppresses the character; it never falls back to US.
#[inline(never)]
pub fn keyboard_usage(s: &mut (impl Storage + ?Sized), ch: u8) -> Option<(u8, u8)> {
    let mut page = Page([0; PAGE_BYTES]);
    page.load(s, false).ok()?;
    if !page.has_keymap() {
        return super::keyboard::ascii(ch);
    }
    let offset = KEYMAP_OFFSET + usize::from(ch) * usize::from(KEYMAP_ENTRY_BYTES);
    (offset < KEYMAP_END && page.0[offset + 1] != 0).then(|| (page.0[offset], page.0[offset + 1]))
}

/// Loader word of a cleared page: no ROM handoff, nothing initialized.
pub const ERASED_WORD: u32 = u32::MAX;

/// Recovery deliberately operates on raw pages, including corrupt metadata.
/// `erase` = false preserves every non-loader byte; true erases the metadata.
#[inline(never)]
pub fn recovery(
    s: &mut (impl Storage + ?Sized),
    word: u32,
    erase: bool,
) -> Result<(), StorageError> {
    let mut page = Page([0xff; PAGE_BYTES]);
    if !erase {
        s.config_read(0, &mut page.0)?;
    }
    page.0[..MAGIC_OFFSET].copy_from_slice(&word.to_ne_bytes());
    s.config_write(&page.0)
}
