# Shared CCID short-APDU card contract

CanoKey and vLEI use `canokey_transport::ccid::ShortApdu`, including
card identity, slot/control-envelope validation, USB-ICC power handling,
read-only parameters, success bError and logical slot activation. Their ingress
backing and asynchronous application execution remain separate capabilities.
Only main-loop execution may enter an application. Invalid headers must fail
before reserving its input owner. Power commands and USB reset revoke
selection and authentication; a short APDU may activate the logical slot without
restoring either authority.

The USB interface uses the bulk short APDU descriptor from
[USB-ICC ICCD 1.0](https://www.usb.org/sites/default/files/DWG_Smart-Card_USB-ICC_ICCD_rev10.pdf)
Table 5.1-1. T=1, `dwFeatures=0x00020840`, IFSD 254 and a 271-byte message
limit describe an integrated card. The legacy 5 V, 3580 kHz and 9600 bps
fields are fixed independently of ATR timing. Table 6.1-2 specifies
`0x01` at offset 7 of IccPowerOn. Legacy CCID hosts may also send `0x00`
for automatic selection. Other values fail before changing slot ownership.
Bytes 8 and 9 must be zero. Short XfrBlock requires all three bytes at
offsets 7–9 to be zero (Table 6.1-6). The receiver reports the first
nonzero byte in that range and drains the body without acquiring an APDU
owner. ISO 7816 command chaining remains available within the APDU.

Successful responses set bError to zero (§6.1.2). Time extensions carry
their BWT multiplier. A busy slot uses the vendor-defined error `0xC0`
because Table 6.1-9 excludes the CCID busy code `0xE0`. A paired CCID
ABORT retains CCID's CMD_ABORTED for the interrupted command.

For compatibility with CCID drivers the device also handles GetSlotStatus,
GetParameters, repeated PowerOn and ABORT. GET_CLOCK_FREQUENCIES and
GET_DATA_RATES each return one little-endian DWORD with the fixed descriptor
value when the host provides at least four bytes. The ICCD table counts
remain zero. USB suspend preserves the logical session.

GetParameters returns `11 10 00 65 00 fe 00` (hexadecimal): Fi/Di,
T=1 direct convention/checksum, guard time, BWI/CWI, clock stop, IFSC and NAD
(CCID 1.1 section 6.1.8). BWI6/CWI5 and IFSC254 agree with ATR TB3/TA3.
For hosts using the legacy clock, ISO 7816-3 gives BWT approximately 6.385 s,
longer than the common 500 ms CCID time-extension interval.

The USB device pairs a slot-zero control ABORT with a bulk PC_to_RDR_Abort
using the same sequence number (CCID 1.1 sections 5.3.1 and 6.1.13).
That number is independent of the interrupted command. The IRQ publishes
the control request and cooperative progress stops time extensions. The
foreground drains declared OUT bodies and rejects intervening commands with
CMD_ABORTED. A bulk half observed first can wait up to the local 2000 ms
receive deadline. A posted IN reply finishes on its original lease. An
unposted APDU reply becomes a header-only error and its continuation closes.
Only submitting a matching successful SlotStatus or resetting the interface
clears the pending cancellation. Cancellation cannot roll back persistent
operations that already completed.

The receiver reassembles the ten-byte header and rejects bytes beyond dwLength
with BAD_LENGTH, retaining the shared slot/control error
precedence. CCID 1.1 section 6 defines the message header, not a complete-header
first-packet restriction; section 5.2.1 even permits an eight-byte endpoint.
The chosen receiver accepts split headers without treating their prefix as
permission to claim another transport's workspace.

After the complete bounded XfrBlock header validates, Backend::admit runs once.
CanoKey reserves CCID RX and checks HID and WebUSB ownership there without
releasing the previous owner; a fragmented header cannot bypass or perform this
admission early. Refusal stays latched while the declared body drains.
Transport::prepare calls Backend::commit only for a complete valid short APDU,
after the final HID check and before reply storage selection. Commit releases a
completed WebUSB session before resetting Core. Only that committed transfer
uses the shared APDU allocation through IN completion. Malformed, refused, busy
and commit-failed replies use independent control storage and cannot activate
an inactive slot. Timeout and interface reset never commit a takeover. Power
validates its entire envelope before its separate slot_power admission.

The shared local receive deadline is 2000 ms, using wrapping u32 arrival ticks;
it is not a timeout mandated by CCID. Partial headers expire silently because
no response slot/sequence is known. A valid partial body that expires loses its
RX backing and execution permission, but its declared bytes still drain before
one BAD_LENGTH reply. Rejected/refused envelopes retain CanoKey's complete-drain
rule; they have no application input owner to revoke. Late body bytes must
never become independently executable power/APDU headers. USB reset aborts the
drain. Backend::release cancels only the RX reservation and preserves selection,
authorization and retained input/output. Backend::reset is reserved for card
power and transport reset.

SELECT AID collection and P2 admission are shared with the APDU runtime through
frame::Selection. An unmatchable name is drained before final rejection; P2
errors precede name matching. Only a completely validated SELECT can change
selection. The same selected applet retains its grants. Rejected USB SELECT
revokes FIDO only; NFC retains its selection and unfinished FIDO command prefix.

Both USB facades process the mailbox arrival tick before checking current loop
time. This accepts a continuation that arrived before the deadline even if the
loop runs later. Presence progress remains a transport-only bodyless slot-status
path: it never expires a session or consumes power/APDU packets.

Host wire cases exercise split-header reassembly, recovery, deferred WebUSB
takeover and concurrent control/bulk replies. Physical USB timing and the CanoKey
product stack require board acceptance.
