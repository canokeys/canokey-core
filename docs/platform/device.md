<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust device orchestration and platform boundary

See [the execution diagrams](../architecture/execution.md) for the order of
boot, command dispatch, progress callbacks and reset cleanup.

`crates/ffi/src/runtime/device.rs` owns product boot, mode selection, first-boot format permission,
mount/install ordering, self-check sequencing, fault indication, main-loop
transport dispatch and contactless field-loss reset. Boot probes storage before
formatting. A valid ADMIN reset record recovers an erased or torn configuration.
Formatting requires a readable, uninitialized configuration and either a mounted
volume without a reset record or an explicitly unformatted device. Other mount
failures stop boot. The platform exposes raw GPIO,
clock, reset, self-check, timer and USB/NFC controller actions.

Live ADMIN configuration changes publish LED and WebUSB landing settings to
disjoint device/USB state. Ordinary wired presence prompts toggle the LED
every 250 ms and restore its configured idle state on success, cancellation
and timeout. Stored identity comes directly from the raw configuration page
without a nested Core or LittleFS session borrow.

`crates/ffi/src/transport/` contains the USB packet mailboxes, reset generations
and endpoint report leases. `crates/ffi/src/runtime/timer.rs` owns the single
transport callback lease. CCID extension bytes and their repeated transmission live in the CCID
IRQ state, not in the shared applet workspace. IRQ callbacks cannot borrow Core,
LittleFS or crypto state. Main-loop handoff is masked through the hardware DCD
lock. Generation and reset flags use relaxed atomic loads. Reset invalidates
old report generations, and rearming input happens only after the main-loop copy.

The board retains early recovery startup and hardware fault handling required
by the existing 48-vector/ResumeLoader boot contract. Normal firmware does not
use native main-loop, applet, USB protocol or transport scheduling code. The
remaining native storage service is a LittleFS adapter, including raw record
reads/writes/staging and filesystem allocation queries. ADMIN owns storage
attribution, page validation/update, access checks and response encoding.

The Core `rust-transports` CTest exercises device startup, timer callbacks,
CCID, CTAPHID, keyboard and USB feature combinations. CIU's
`tests/host/run_fixtures.py` runs the native DCD, timer and LittleFS fixtures.
See the [Core test guide](../testing/README.md).

During a CCID or WebUSB core call, cooperative progress services competing HID
initial reports with CHANNEL_BUSY (or INVALID_CHANNEL for an invalid CID).
This path reads only the HID header and never calls Core, transport polling,
reset, or session cleanup. HID CANCEL cannot cancel the unrelated APDU, and
continuations are drained. A pending USB reset is left for normal main-loop
cleanup after the core call returns. Endpoint-owned error packets remain
immutable until IN completion; a second request stays queued while IN is busy.
The `hid-usb` fixture verifies these rules and the USB fixture checks that both
CCID and WebUSB progress dispatch reach the foreign-HID service.

### USB ownership and resets

CanoKey allows 30 seconds for a pending USB APDU reply. CCID starts the
timer when execution returns, including any wait for an outstanding time
extension. WebUSB allows 30 seconds to fetch a prepared response and another
30 seconds to complete its IN transfer. Status polls cannot prolong these
deadlines. The main loop checks expiry with wrapping millisecond ticks.
Completion before abort wins. Time alone never releases controller-owned bytes.

On expiry the USB facade closes any outstanding IN lease under the USB mask
before the main loop clears the response and resets the owning interface.
CCID halts bulk IN so the host can synchronize the data toggle with
`CLEAR_FEATURE(ENDPOINT_HALT)`. A new SETUP reopens EP0 after an aborted
WebUSB fetch. Unrelated interfaces keep their sessions.

Keyboard presses and neutral releases share a two-packet EP1 transfer.
The press acknowledgement submits the release even when the foreground is
busy. A completed WebUSB session permits keyboard service while retaining
selection. Core still inhibits output for presence, chains and pending responses.
GET_REPORT returns the active keyboard input or LED state. CTAPHID returns
a neutral input report to keep messages on the interrupt pipe. Nonzero keyboard
SET_IDLE durations use 4 ms units and restart on completion. The idle path
never repeats CTAPHID payloads.

After the last WebUSB IN packet, the foreground erases the shared buffer
before reuse, including when CCID takes over immediately. This keeps the
status OUT interrupt responsive to consecutive control transfers.

Once a WebUSB response completes, Hold changes to Idle after more than
2000 ms from the fetch SETUP or the latest Hold status poll. This releases
the transport reservation while preserving card selection and authorization
for the next command. A complete CCID transfer header reserves that transaction
and rejects new WebUSB commands without revoking the previous owner. A complete
valid short APDU or slot power request commits takeover only after EP0 has
released its bytes and Core can yield. Input chains, unread responses (including
certificate cursors and crypto streams) and retained workspace state block
takeover regardless of response size. The main loop releases the old WebUSB
session before resetting Core. Only a committed APDU uses the shared reply
allocation; malformed, refused and busy CCID replies use independent control
storage. Completion, timeout and interface reset release the CCID reservation.
Slot-status polling, keyboard traffic and HID INIT/CANCEL do not take over.

HID can borrow the workspace while retaining idle APDU selection and
other applets' grants. Inline control reports need no loan. A USB
`SET_INTERFACE` resets only the selected endpoint set. Resetting the APDU
owner during a HID loan marks the retained context for reset before the
next APDU. Resetting HID revokes CTAP authorization across interfaces
while preserving another interface's reply. See the
[handoff rules](../architecture/execution.md#authorization-and-resource-lifetime).

A bus reset or configuration change invalidates the old mailboxes.
[Reset service](../architecture/execution.md#ccid-command-and-reset) gates
foreground consumption of new packets until Core cleanup finishes. During
enumeration the same handlers retire stale work without dispatching applet
commands. The `usb-sessions` fixture exercises cross-interface ownership,
staged HID input, live responses, grant revocation and slot power.
