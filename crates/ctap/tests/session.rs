// SPDX-License-Identifier: Apache-2.0
use canokey_ctap::session::{Boundary, IdleWindow};

#[test]
fn assertion_idle_window_includes_the_limit_across_clock_wrap() {
    let start = u32::MAX - 1000;
    let mut window = IdleWindow::new(());
    window.refresh((), start);
    assert!(window.accepts(&(), start.wrapping_add(30_000), Boundary::AfterLimit));
    assert!(!window.accepts(&(), start.wrapping_add(30_001), Boundary::AfterLimit));
    assert_eq!(
        core::mem::size_of::<IdleWindow<()>>(),
        core::mem::size_of::<u32>()
    );
    assert_eq!(
        core::mem::align_of::<IdleWindow<()>>(),
        core::mem::align_of::<u32>()
    );
}

#[test]
fn connection_binding_and_exact_expiry_are_explicit() {
    let mut window = IdleWindow::new((0x01020304u32, 7u32));
    window.refresh((0x01020304, 7), 100);
    assert!(window.accepts(&(0x01020304, 7), 30_099, Boundary::AtLimit));
    assert!(!window.accepts(&(0x01020304, 7), 30_100, Boundary::AtLimit));
    assert!(window.accepts(&(0x01020304, 7), 30_100, Boundary::AfterLimit));
    assert!(!window.accepts(&(0x01020304, 8), 101, Boundary::AtLimit));
    assert!(!window.accepts(&(0x01020305, 7), 101, Boundary::AtLimit));
    window.refresh((0x01020305, 8), 200);
    assert!(window.accepts(&(0x01020305, 8), 201, Boundary::AtLimit));
    assert!(!window.accepts(&(0x01020304, 7), 201, Boundary::AtLimit));
}

#[test]
fn standard_error_disposition_preserves_rejected_auth_but_revokes_uncertain_state() {
    for status in 0x00..=0xff {
        assert_eq!(
            canokey_ctap::session::reset_on_error(status),
            status == 0x7f
        );
    }
}

#[test]
fn agreement_loss_erases_identity_before_retaining_only_standard_permissions() {
    struct Owner {
        erased: bool,
        permissions: u16,
        token: [u8; 32],
        issued: u32,
        last_used: u32,
        rp: [u8; 32],
    }
    impl canokey_ctap::session::PinAgreement for Owner {
        fn erase_agreement(&mut self) {
            self.erased = true;
        }
        fn permissions(&self) -> u16 {
            assert!(self.erased);
            self.permissions
        }
        fn retain_permissions(&mut self, permissions: u16) {
            assert!(self.erased);
            self.permissions = permissions;
        }
    }
    for permissions in 0x0000..=0xffff {
        let mut owner = Owner {
            erased: false,
            permissions,
            token: [0xa5; 32],
            issued: 10,
            last_used: 20,
            rp: [0x5a; 32],
        };
        canokey_ctap::session::lose_pin_agreement(&mut owner);
        assert!(owner.erased);
        assert_eq!(owner.permissions, permissions & 0x00ff);
        assert_eq!(owner.token, [0xa5; 32]);
        assert_eq!((owner.issued, owner.last_used), (10, 20));
        assert_eq!(owner.rp, [0x5a; 32]);
    }
}
