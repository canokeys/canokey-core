// SPDX-License-Identifier: Apache-2.0
//! One session-owned workspace, lent by the registry to the selected applet.
//! Key material, crypto input and result are simultaneously live at the crypto
//! boundary. Certificates and encoded import messages never occupy this area.
#[cfg(any(crypto_applet, feature = "admin"))]
use crate::platform_api::KeyMaterial;
/// Byte offsets in retained SM2 exchange state, separate from the primitive
/// input packet: our ephemeral scalar, our ephemeral/static public X||Y,
/// then our length-prefixed identity. No SEC1 04 point prefixes are stored.
#[cfg(feature = "piv")]
pub mod agreement_layout {
    pub const SCALAR: usize = 0;
    pub const SCALAR_BYTES: usize = 32;
    pub const EPHEMERAL_PUBLIC: usize = SCALAR + SCALAR_BYTES;
    pub const PUBLIC_BYTES: usize = 64;
    pub const STATIC_PUBLIC: usize = EPHEMERAL_PUBLIC + PUBLIC_BYTES;
    pub const ID_LENGTH: usize = STATIC_PUBLIC + PUBLIC_BYTES;
    pub const ID: usize = ID_LENGTH + 1;
    pub const ID_CAPACITY: usize = 32;
    pub const SIZE: usize = ID + ID_CAPACITY;
}
// Bounded non-streaming request capacity in bytes (including Ed25519 messages).
pub const INPUT_BYTES: usize = 544;
// RSA-4096 output (512 bytes) plus room for protocol wrappers.
#[cfg(any(crypto_applet, feature = "admin"))]
pub const OUTPUT_BYTES: usize = 528;
/// A temporary split borrow of the classic fields in the session reservation.
pub struct Workspace<'a> {
    #[cfg(any(crypto_applet, feature = "admin"))]
    #[cfg_attr(all(not(crypto_applet), not(feature = "ndef")), expect(dead_code))]
    pub key: &'a mut KeyMaterial,
    #[cfg(feature = "piv")]
    pub agreement: &'a mut [u8; agreement_layout::SIZE],
    pub input: &'a mut [u8; INPUT_BYTES],
    #[cfg(any(crypto_applet, feature = "admin"))]
    pub output: &'a mut [u8; OUTPUT_BYTES],
}
impl Workspace<'_> {
    #[cfg_attr(all(not(crypto_applet), not(feature = "ndef")), expect(dead_code))]
    pub fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        clear_classic(
            #[cfg(any(crypto_applet, feature = "admin"))]
            self.key,
            self.input,
            #[cfg(feature = "piv")]
            self.agreement,
            memory,
        );
        #[cfg(any(crypto_applet, feature = "admin"))]
        memory.wipe(self.output);
    }
}
pub(crate) struct Classic {
    #[cfg(any(crypto_applet, feature = "admin"))]
    pub key: KeyMaterial,
    #[cfg(feature = "piv")]
    pub agreement: [u8; agreement_layout::SIZE],
    pub input: [u8; INPUT_BYTES],
}
impl Classic {
    const fn new() -> Self {
        Self {
            #[cfg(any(crypto_applet, feature = "admin"))]
            key: KeyMaterial::new(),
            #[cfg(feature = "piv")]
            agreement: [0; agreement_layout::SIZE],
            input: [0; INPUT_BYTES],
        }
    }
    pub(crate) fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        clear_classic(
            #[cfg(any(crypto_applet, feature = "admin"))]
            &mut self.key,
            &mut self.input,
            #[cfg(feature = "piv")]
            &mut self.agreement,
            memory,
        );
    }
}
fn clear_classic(
    #[cfg(any(crypto_applet, feature = "admin"))] key: &mut KeyMaterial,
    input: &mut [u8; INPUT_BYTES],
    #[cfg(feature = "piv")] agreement: &mut [u8; agreement_layout::SIZE],
    memory: &(impl crate::platform_api::Memory + ?Sized),
) {
    #[cfg(feature = "piv")]
    memory.wipe(agreement);
    #[cfg(any(crypto_applet, feature = "admin"))]
    {
        memory.wipe(&mut key.bytes);
        key.bits = 0;
        key.reserved = 0;
    }
    memory.wipe(input);
}
macro_rules! workspace_view {
    ($(#[$attr:meta])* $with:ident, $plain:ident, $variant:ident, $ty:ty, $reuse:expr) => {
        $(#[$attr])*
        pub fn $with(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) -> &mut $ty {
            if !$reuse || !matches!(self, Self::$variant(_)) {
                self.wipe_active(memory);
                *self = Self::$variant(<$ty>::new());
            }
            let Self::$variant(view) = self else { unreachable!() };
            view
        }
        $(#[$attr])*
        pub fn $plain(&mut self) -> &mut $ty {
            let memory = canokey_platform_api::default_memory();
            self.$with(&memory)
        }
    };
}
#[allow(clippy::large_enum_variant)]
pub(crate) enum Primitive {
    Classic(Classic),
    #[cfg(feature = "ctap")]
    Ctap(crate::platform_api::CryptoScratch),
}
/// Response bytes survive the classic-to-PQ primitive transition in place.
pub struct Working {
    pub(crate) primitive: Primitive,
    #[cfg(feature = "ctap")]
    pub(crate) framing: crate::applets::ctap::pq::Framing,
    #[cfg(all(not(feature = "ctap"), any(crypto_applet, feature = "admin")))]
    output: [u8; OUTPUT_BYTES],
}
impl Working {
    const fn new() -> Self {
        Self {
            primitive: Primitive::Classic(Classic::new()),
            #[cfg(feature = "ctap")]
            framing: crate::applets::ctap::pq::Framing::new(),
            #[cfg(all(not(feature = "ctap"), any(crypto_applet, feature = "admin")))]
            output: [0; OUTPUT_BYTES],
        }
    }
    fn clear(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        match &mut self.primitive {
            Primitive::Classic(c) => c.clear(memory),
            #[cfg(feature = "ctap")]
            Primitive::Ctap(c) => memory.wipe(c.bytes_mut()),
        }
        #[cfg(feature = "ctap")]
        self.framing.clear(memory);
        #[cfg(all(not(feature = "ctap"), any(crypto_applet, feature = "admin")))]
        memory.wipe(&mut self.output);
    }
}

/// Alternative views of the same session reservation. Streaming PQ operations
/// never coexist with a classic RSA key/input/result workspace.
#[allow(clippy::large_enum_variant)]
pub enum SessionWorkspace {
    Working(Working),
    #[cfg(feature = "ctap")]
    CtapRequest(crate::applets::ctap::Request),
    #[cfg(feature = "ctap")]
    CtapMessage(crate::applets::ctap::message::MessageParser),
    #[cfg(feature = "ctap")]
    U2fRequest(crate::applets::ctap::u2f::Request),
    #[cfg(feature = "piv")]
    Stream(crate::platform_api::CryptoScratch),
    #[cfg(feature = "piv")]
    Attestation(crate::applets::piv::attestation::Attestation),
}
impl SessionWorkspace {
    pub const fn new() -> Self {
        Self::Working(Working::new())
    }
    pub(crate) fn wipe_active(&mut self, memory: &(impl crate::platform_api::Memory + ?Sized)) {
        match self {
            Self::Working(w) => w.clear(memory),
            #[cfg(feature = "ctap")]
            Self::U2fRequest(r) => r.clear(memory),
            #[cfg(feature = "piv")]
            Self::Stream(s) => memory.wipe(s.bytes_mut()),
            #[cfg(feature = "piv")]
            Self::Attestation(a) => a.clear(memory),
            #[cfg(feature = "ctap")]
            Self::CtapRequest(request) => request.clear(memory),
            #[cfg(feature = "ctap")]
            Self::CtapMessage(request) => request.clear(memory),
        }
    }
    #[inline(never)]
    pub fn classic_with(
        &mut self,
        memory: &(impl crate::platform_api::Memory + ?Sized),
    ) -> Workspace<'_> {
        if !matches!(
            self,
            Self::Working(Working {
                primitive: Primitive::Classic(_),
                ..
            })
        ) {
            self.wipe_active(memory);
            *self = Self::Working(Working::new());
        }
        let w = match self {
            Self::Working(w) => w,
            #[cfg(any(feature = "piv", feature = "ctap"))]
            _ => unreachable!(),
        };
        let c = match &mut w.primitive {
            Primitive::Classic(c) => c,
            #[cfg(feature = "ctap")]
            _ => unreachable!(),
        };
        Workspace {
            #[cfg(any(crypto_applet, feature = "admin"))]
            key: &mut c.key,
            #[cfg(feature = "piv")]
            agreement: &mut c.agreement,
            input: &mut c.input,
            #[cfg(feature = "ctap")]
            output: (&mut w.framing.bytes[..OUTPUT_BYTES]).try_into().unwrap(),
            #[cfg(all(not(feature = "ctap"), any(crypto_applet, feature = "admin")))]
            output: &mut w.output,
        }
    }
    #[cfg(any(feature = "piv", feature = "ctap"))]
    #[inline(never)]
    pub fn classic(&mut self) -> Workspace<'_> {
        let memory = canokey_platform_api::default_memory();
        self.classic_with(&memory)
    }
    #[cfg(feature = "ctap")]
    pub(crate) fn wipe_classic_key(
        &mut self,
        memory: &(impl crate::platform_api::Memory + ?Sized),
    ) {
        if let Self::Working(Working {
            primitive: Primitive::Classic(classic),
            ..
        }) = self
        {
            memory.wipe(&mut classic.key.bytes);
        }
    }
    #[cfg(feature = "ctap")]
    pub(crate) fn ctap_stream(&mut self) -> Option<crate::applets::ctap::pq::Stream<'_>> {
        if let Self::Working(Working {
            primitive: Primitive::Ctap(crypto),
            framing,
        }) = self
        {
            Some(crate::applets::ctap::pq::Stream { crypto, framing })
        } else {
            None
        }
    }
    workspace_view!(
        #[cfg(feature = "ctap")]
        ctap_request_with,
        ctap_request,
        CtapRequest,
        crate::applets::ctap::Request,
        true
    );
    #[cfg(feature = "ctap")]
    pub fn cancel_ctap_request(&mut self) {
        if let Self::CtapRequest(request) = self {
            let memory = canokey_platform_api::default_memory();
            request.clear(&memory);
            *request = crate::applets::ctap::Request::new();
        }
    }
    workspace_view!(
        #[cfg(feature = "piv")]
        #[inline(never)]
        stream_with,
        stream,
        Stream,
        crate::platform_api::CryptoScratch,
        false
    );
    workspace_view!(
        #[cfg(feature = "piv")]
        #[inline(never)]
        attestation_with,
        attestation,
        Attestation,
        crate::applets::piv::attestation::Attestation,
        false
    );
}
