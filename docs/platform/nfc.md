# Rust NFC and NDEF integration

See the [NFC sequence diagram](../architecture/execution.md#nfc-frame-and-waiting-time-extension)
for the handoff between frame decoding, Core execution and the WTX timer.

Canary and Canary 2 select USB or NFC at startup. Canary 2 keeps that choice
until reset. Canary monitors the mode pin and resets on a mode change.
CanoKey Air always starts in NFC mode.

`runtime::nfc` owns ISO-DEP block numbers, bounded command delivery, chaining,
duplicate suppression and at most two packet retransmissions. Dual-interface
products stop USB before lending the foreground CCID receiver storage to
the RF frame. The USB IRQ mailboxes stay separate. The CCID response buffer
holds the APDU independently so that a new RF frame cannot overwrite a reply
needed for retransmission. Rebinding the frame requires the NFC IRQ lock and
no outstanding frame loan. Returning to USB requires a reset.

Air has its own RF frame and 261-byte APDU buffer. Both configurations enter
the shared Core as owner 4 and use a 27-byte tail for inline envelopes.
Selected standalone FIDO bodies above 279 bytes use transient PKE staging, up to 1296 bytes.
Each FIDO extended command's Le controls continuous response aggregation. Core
GET RESPONSE owns the actual response cursor. The facade removes intermediate
61xx trailers only in this compatibility mode.

Inline envelope length is checked with the shared ISO decoder layout before
applet dispatch. Malformed requests close FIDO input/output while preserving
unrelated applet write cursors and grants. They cannot trigger NDEF/OpenPGP
command abort merely because their header resembles an applet command.

## ISO-DEP frames and FIFO ownership

The FM11NT082C FIFO holds 32 bytes. Products with FSC above 32 bytes enable
the FIFO watermark interrupt. RX drains 24 bytes at each watermark and uses
the FIFO count at RX_DONE. For co-latched RX_DONE and watermark flags one
counted drain handles both. The frontend checks CRC, parity and frame format.
Hardware errors, a new activation or a reset revoke partial transfers.
FIFO-sized profiles can read the complete frame at RX_DONE.

Keep the zero-initialized `[u8; FSC]` separate from `Io` state. Initialize
the static state with `Io::new(0, None)` and bind the exclusive backing
reference at startup with `Io::new(now, Some(frame))` under the IRQ lock.
Products with asynchronous polling supply their policy in
`Io<'static, PollingPolicy, FSC>`.

CanoKey checks the generation and calls `take_frame()` under the IRQ lock.
The returned `ReceivedFrame` owns the only reference to the frame until
`return_frame()`. IRQs continue to observe field loss and drain any new
frame, including its tail if the loan ends midway through a drain. Link
decoding and request staging run outside the lock. The main loop returns
the loan under the IRQ lock before acting on its event. A changed generation
suppresses the event and the next poll resets the old Link and request lease.
Callers with their own frame buffer can use `take()` to copy the mailbox.

TX stages the encoded I-block in the IRQ-owned frame buffer and starts with
up to 32 bytes. When 8 bytes remain, each refill writes up to 24 bytes.
The facade releases the IRQ lock after each bus operation or bounded sequence
of operations. TX_DONE confirms delivery and lets the main loop advance its
cursor. A premature TX_DONE, FIFO over/underflow or bus error cancels the
transfer. The masked FIFO_EMPTY bit may still be latched from before TX.
Only the FIFO over/underflow bit reports a FIFO error. The main loop retains
PCB and INF length for exact retransmission from the existing APDU response
window. ACK, WTX, deselect and asynchronous polling replies use the small
inline packet.

At startup NFC stops USB before taking the APDU window. Link reset erases
the entire allocation, including any CCID or WebUSB tail beyond the NFC
window. Between resets, RF retransmission retains the current response until
the next accepted I-block.

The APDU window can already contain an accepted request prefix, bytes still
needed for retransmission, or data owned by an applet while the next RX
frame is unvalidated. Reusing it for FIFO fragments would overwrite live
data before CRC and block-number checks. TX uses the same separate frame
backing as RX. A direct TX read lease on the APDU reply would still require
the RX allocation. The current contiguous wire representation requires
FSC bytes for RX including PCB and CRC, and at most FSC minus two bytes
for TX because hardware appends the CRC.

In Level-4 mode the frontend handles RATS/ATS and PPS and delivers the
subsequent frames via FIFO. The first complete data frame latches FSDI from
the high nibble of `0xFFF6` for the current generation. Valid codes 0 through 8
give FSD 16 through 256 bytes. Reserved codes use the minimum 16 bytes.
An I-block, including PCB and hardware-generated CRC, fits within the
smaller of reader FSD and product TX capacity. Watermarks, chaining and
retries preserve the generation.

The IRQ runtime schedules WTX every 120 ms while Core executes. FWI 9
allows about 154.7 ms, including dispatch, IRQ latency and FIFO service.
The one-shot timer alone determines expiry. Rechecking the millisecond
tick can skip a whole interval when Flash writes mask interrupts.
Dirty links recover after 200 ms. A power-on, new activation, HALT or forced recovery revokes the old
turn. Loss during execution cancels the command when observed, with Core
cleanup after its call returns. An outstanding WTX echo retains the turn
even if Core has finished. An idle clean link retains authorization.

Coalesced HALT/ACTIVE interrupts check errors and overflow before reading the
live RF state. RATS/PPS states 9 and 10 supersede an older HALT, revoke the
old session and preserve the newly received frame. Other states retain HALT
priority. A failed state read cannot publish FIFO bytes. Forced RF silence
masks the active-high MAIN IRQ sources with `0xFF`. Recovery drains latched IRQs
and restores the runtime mask after unsilence, including after a mask-write error.

A queued frame retains its RF reply turn while the main loop decodes or stages
its bytes. The IRQ drains bounded overlapping frames through a 32-byte local
window without decoding them. Each drain wipes the entire window with volatile
stores even if the FIFO read fails. Hardware length, bus and
IRQ errors still trigger recovery. An unsolicited ACK releases its turn without
resetting the applet.
The turn also excludes early packets during APDU execution until an APDU reply
or WTX transmits. A matching WTX echo permits the response. Wrong echoes,
ACKs, NAKs and deselect after WTX cancel it. Deselect retains its protocol echo
for the main loop.

## ATS provisioning

Canary 2 and Canary use `runtime::nfc_provision` for EEPROM configuration, ATS,
ATQA/SAK and identity CRC. On CanoKey Air, CKBL provisions the same fields
in download mode. The application skips EEPROM access and still prepares the
I²C bus, sets the interrupt masks and enables the GPIO interrupt.

On boards that provision the chip at application startup, the runtime
compares before programming, waits for each write and verifies readback.
It always releases chip select. The boot entrypoint runs before GPIO IRQs
are enabled. FM11NT082C v1.2 Figure 3-2 and Table 4-1 place TL/T0 at
`0x03B0/0x03B1` and TA1/TB1/TC1 at `0x03B4..0x03B6`. Provisioning leaves
`0x03B2` (VOUT) and `0x03B3` (I2C address `0x57`) intact.

CanoKey NFCC advertises FSC=256 bytes in ATS `05 78 00 94 00`.
TB1 specifies FWI=9 and SFGI=4 (about 4.8 ms after ATS).
The FM11NT loads EEPROM on power-up. A new ATS can therefore be relied
upon after the frontend loses power, restarts, and answers a fresh RATS.
A CIU-only reset while the frontend remains powered does not guarantee
reload. On cold RF startup the frontend can advertise ATS before the MCU
arms FIFO service, including on later boots after EEPROM has been updated.

## NDEF and contactless applet policy

NDEF streams its 1024-byte file. Only complete UPDATE BINARY frames publish
data. Records `0x6D` and `0x6E` use filenames `6d` and `6e`. ADMIN `07` resets
NDEF and `08` sets read-only mode (P1=0/1). Both require ADMIN authentication.
Read-only failure reloads persisted permissions. NDEF reads and writes enforce
the CC access bytes.

The NFC firmware skips the touch sensor. CTAP2 credential commands
share the [NFC power-on UP grant](../applets/ctap.md#nfc-credential-user-presence).
Products with a touch pad require five touches over USB for ADMIN factory
reset and return `0x6985` over NFC. Products without touch consume the same
NFC power-on grant for [factory reset](../applets/admin-pass.md#product-capabilities).

### OpenPGP and PIV tap window

The card treats NFC power-on as a tap. Each required OpenPGP or PIV touch
checks that the request is live and that saturating boot uptime is below
15,000 ms. On cancellation or expiry, OpenPGP UIF returns `0x6600` and PIV
returns `0x6400`. Several operations may use one tap, including both phases
of PIV management authentication. PIN and management authorization rules still apply.
These checks neither consume nor require the CTAP/ADMIN grant.

USB gesture caches are ignored and left unchanged. Commands, applet switches,
session resets and RF link reactivation cannot restart the window. After it
closes, remove the card until it loses power and present it again. A reader
that cycles the RF supply can also start a new window without physical
movement. A tap therefore cannot prove separate consent for each operation.

## Validation

- Core CTest `nfc-touch` runs signing commands through the NFC transport, including
  expiry between PIV management authentication phases, link reactivation,
  simulated power cycling and clock wrap.
- `python3 tests/host/run_fixtures.py --fixture nfc` from the CIU checkout exercises the raw bus adapter.
- FFI host tests `--lib nfc`: fragmentation, retransmission, FIDO aggregation,
  WTX and reset with mocked Core and registers.
- `cargo test -p canokey-transport --test nfc_fifo` checks bounded FIFO,
  co-latched flags, reader limits, errors, 256-byte RX/TX and retransmission.
- Rust `--test nfc`: wire, lifecycle, IRQ register and provisioning failure tests.
- Rust `--test ndef`: file policy and actual Core/registry frame routing.
- Combined host `core-behavior`: ADMIN NDEF authorization and read-only/reset APDUs.
- Build the `canary`, `falcon` and `card` presets in the CIU checkout to verify Flash capacity.

The CIU port tracks firmware capacity, the boot gate and hardware validation
in `docs/current-status.md`.

The native-endian configuration-page layout is preserved by `runtime::config`.
NFC enable/disable (`14`, P1=0 read or P1=1 authenticated write, P2=0/1), ADMIN
configuration (`40`) and six-byte configuration readback (`42`, Le>=6) share that
policy. Contactless-only products omit the NFC switch; see
[ADMIN product capabilities](../applets/admin-pass.md#product-capabilities). OpenPGP/PIV use independent NFC/contact bits; WebAuthn guards APDU and
CTAPHID CBOR; NDEF selection and PASS output honor their flags. Factory reset
rebuilds the page from defaults, including NFC and keyboard layout, retaining
only the serial and its validity from the user fields. The page buffer is aligned, local to configuration calls and never
live across crypto. No additional static configuration page is allocated.

Erased pages use legacy defaults without programming Flash during a read.
Malformed non-erased pages and read errors deny restricted features; this
intentionally avoids enabling default permissions after a torn write. During a session, ADMIN
can repair metadata after authentication. At boot, Core can recover a torn or erased page from the validated
[ADMIN reset record](../applets/admin-pass.md#command-admission). The device
checks for that record before first-use formatting. Invalid records or a
damaged page without a reset record prevent service. Ordinary settings
updates preserve a valid page's unrelated bytes. Configuration writes read
the loader-owned word again before the aligned full-page write. Write failure is uncertain; subsequent reads
reload and validate actual storage rather than relying on a success cache.
