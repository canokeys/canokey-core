// SPDX-License-Identifier: Apache-2.0
use canokey_ctap::{
    credential::POLICY_OFFSET,
    resident::{
        self, Entry, FIXED_BYTES, LARGE_BLOB_KEY, LARGE_BLOB_KEY_BYTES, MAX_BYTES, RESIDENT,
    },
};

#[test]
fn ctg2_member_uses_exactly_the_tail_declared_by_its_policy() {
    let mut backing = [0xa5; MAX_BYTES + 1];
    let fields: [&[u8]; resident::FIELD_COUNT] = [
        &[b'r'; 32],
        &[0xff; 64],
        &[b'n'; 64],
        &[b'd'; 64],
        &[0xfe; 32],
    ];
    let key = [0x36; LARGE_BLOB_KEY_BYTES];
    for blob_key in [None, Some(&key)] {
        backing[POLICY_OFFSET] = RESIDENT
            | if blob_key.is_some() {
                LARGE_BLOB_KEY
            } else {
                0
            };
        let end =
            FIXED_BYTES + resident::encode_tail(&mut backing[FIXED_BYTES..], &fields, blob_key);
        assert_eq!(end, if blob_key.is_some() { 359 } else { 327 });
        let entry = Entry::decode(&backing[..end]).unwrap();
        assert_eq!(entry.rp.as_bytes(), fields[0]);
        assert_eq!(entry.user, fields[1]);
        assert_eq!(entry.name.as_bytes(), fields[2]);
        assert_eq!(entry.display.as_bytes(), fields[3]);
        assert_eq!(entry.blob, fields[4]);
        assert_eq!(entry.blob_key, blob_key);
        if let Some(stored) = entry.blob_key {
            assert_eq!(
                stored.as_ptr(),
                backing[end - LARGE_BLOB_KEY_BYTES..].as_ptr()
            );
        }
        assert_eq!(backing[end], 0xa5);
        for length in 0..end {
            assert!(Entry::decode(&backing[..length]).is_err());
        }
        assert!(Entry::decode(&backing[..end + 1]).is_err());
        backing[POLICY_OFFSET] ^= LARGE_BLOB_KEY;
        assert!(Entry::decode(&backing[..end]).is_err());
    }
}

#[test]
fn rp_display_preserves_prefix_and_decodable_suffix() {
    let mut backing = [0xa5; resident::RP_DISPLAY_BYTES];
    assert_eq!(
        resident::display_rp(b"example.org", &mut backing),
        b"example.org"
    );
    assert_eq!(backing, [0xa5; resident::RP_DISPLAY_BYTES]);
    assert_eq!(resident::text_prefix(&"ab界".as_bytes()[..4]), b"ab");

    let rp = "https:".to_owned() + &"界".repeat(20) + ".example";
    let display = resident::display_rp(rp.as_bytes(), &mut backing);
    let text = core::str::from_utf8(display).unwrap();
    let suffix = text.strip_prefix("https:…").unwrap();
    assert!(rp.ends_with(suffix));
    assert!(suffix.ends_with(".example"));
    assert!(display.len() <= resident::RP_DISPLAY_BYTES);
}
