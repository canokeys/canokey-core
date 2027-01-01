// SPDX-License-Identifier: Apache-2.0
pub(crate) mod command;
#[cfg(feature = "usb-hid")]
pub(crate) mod io;
#[cfg(feature = "usb-hid")]
pub(crate) mod link;

// Progress can enter a link-only turn while a command turn is suspended
// inside Core. Keep construction private even to sibling transport code.
mod state {
    pub(super) struct Turn<P = ()>(core::marker::PhantomData<*mut P>);

    impl<P> Turn<P> {
        /// # Safety
        /// Stay on the serialized foreground with no live link borrow. Only
        /// the installed Provider may enter the command path, outside any
        /// existing Core, HID or staging lease borrow. Progress uses P = ()
        /// and must neither reset nor poll commands.
        #[inline]
        pub(super) unsafe fn enter<R>(run: impl FnOnce(&mut Self) -> R) -> R {
            run(&mut Self(core::marker::PhantomData))
        }
    }
}
use state::Turn;

type Report = [u8; canokey_protocol::ctaphid::REPORT_SIZE];
