// SPDX-License-Identifier: Apache-2.0
use canokey_ctap::{
    platform_api::Sm2Settings,
    settings::{self, Sm2, WriteError},
};
use canokey_platform_api::StorageError;

#[test]
fn codec_preserves_signed_big_endian_fields_and_rejects_reserved_ids() {
    let default_wire = [0xff, 0xfe, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff];
    assert_eq!(Sm2::DEFAULT.encode(), default_wire);
    assert_eq!(Sm2::decode(&default_wire), Some(Sm2::DEFAULT));

    let custom = Sm2 {
        curve: i32::MAX,
        algorithm: i32::MIN,
    };
    let custom_wire = [0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00];
    assert_eq!(custom.encode(), custom_wire);
    assert_eq!(Sm2::decode(&custom_wire), Some(custom));

    for curve in (0..=8).chain(256..=259) {
        let value = Sm2 {
            curve,
            ..Sm2::DEFAULT
        };
        assert_eq!(Sm2::decode(&value.encode()), None);
    }
    for curve in [i32::MIN, -1, 9, 255, 260, i32::MAX] {
        let value = Sm2 {
            curve,
            ..Sm2::DEFAULT
        };
        assert_eq!(Sm2::decode(&value.encode()), Some(value));
    }
    for algorithm in [-7, -8, -9, -19, -35, -48, -49, -50, -51, -53] {
        let value = Sm2 {
            algorithm,
            ..Sm2::DEFAULT
        };
        assert_eq!(Sm2::decode(&value.encode()), None);
    }
}

struct Record {
    wire: [u8; settings::RECORD_BYTES],
    read: Result<usize, StorageError>,
    write: Result<(), StorageError>,
    loads: usize,
    replaces: usize,
}
impl Record {
    fn new() -> Self {
        Self {
            wire: Sm2::DEFAULT.encode(),
            read: Ok(settings::RECORD_BYTES),
            write: Ok(()),
            loads: 0,
            replaces: 0,
        }
    }
}
impl Sm2Settings for Record {
    fn load(&mut self, out: &mut [u8; settings::RECORD_BYTES]) -> Result<usize, StorageError> {
        self.loads += 1;
        out.copy_from_slice(&self.wire);
        self.read
    }
    fn replace(&mut self, wire: &[u8]) -> Result<(), StorageError> {
        self.replaces += 1;
        assert_eq!(wire.len(), settings::RECORD_BYTES);
        if self.write.is_ok() {
            self.wire.copy_from_slice(wire);
        }
        self.write
    }
}

#[test]
fn missing_is_default_but_short_malformed_and_io_errors_are_not() {
    for outcome in [
        Err(StorageError::Missing),
        Err(StorageError::Unavailable),
        Ok(0),
        Ok(7),
        Ok(8),
        Ok(9),
    ] {
        for malformed in [false, true] {
            let mut source = Record::new();
            source.read = outcome;
            if malformed {
                source.wire = Sm2 {
                    curve: 1,
                    algorithm: -7,
                }
                .encode();
            }
            let result = settings::load(&mut source);
            assert_eq!(
                result.is_ok(),
                outcome == Err(StorageError::Missing) || (outcome == Ok(8) && !malformed)
            );
            if let Ok(value) = result {
                assert_eq!(value, Sm2::DEFAULT);
            }
            assert_eq!((source.loads, source.replaces), (1, 0));
        }
    }
}

#[test]
fn invalid_provisioning_never_reaches_storage_and_write_failure_keeps_old_record() {
    for length in 0..=16 {
        if length == settings::RECORD_BYTES {
            continue;
        }
        let mut target = Record::new();
        assert_eq!(
            settings::save(&[0xa5; 16][..length], &mut target),
            Err(WriteError::Length)
        );
        assert_eq!((target.loads, target.replaces), (0, 0));
    }
    for value in [
        Sm2 {
            curve: 1,
            ..Sm2::DEFAULT
        },
        Sm2 {
            algorithm: -7,
            ..Sm2::DEFAULT
        },
        Sm2 {
            algorithm: -48,
            ..Sm2::DEFAULT
        },
    ] {
        let mut target = Record::new();
        assert_eq!(
            settings::save(&value.encode(), &mut target),
            Err(WriteError::Invalid)
        );
        assert_eq!((target.loads, target.replaces), (0, 0));
    }
    let custom = Sm2 {
        curve: 0x01020304,
        algorithm: -1234,
    };
    for error in [false, true] {
        let mut target = Record::new();
        if error {
            target.write = Err(StorageError::Unavailable);
        }
        assert_eq!(
            settings::save(&custom.encode(), &mut target),
            if error {
                Err(WriteError::Storage)
            } else {
                Ok(())
            }
        );
        assert_eq!((target.loads, target.replaces), (0, 1));
        assert_eq!(
            target.wire,
            if error {
                Sm2::DEFAULT.encode()
            } else {
                custom.encode()
            }
        );
    }
}
