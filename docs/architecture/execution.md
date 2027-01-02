# Firmware execution and buffer ownership

Only the **foreground** (the serialized main loop) runs applets. A slow applet can
call back into transport progress while it still owns Core. Hardware interrupts
can arrive during either operation. These three contexts explain why the
firmware has separate mailboxes, response storage and reset counters.

| Context | May do | Limit |
| --- | --- | --- |
| Main loop | Select a transport, admit commands, borrow Core, retire completed transfers | Finish one Core call before starting another |
| Progress inside a Core call | Check cancellation, keep a waiting host informed, handle limited control traffic | Defer new commands, cleanup and reset acknowledgement |
| Controller IRQ or timer | Copy a packet, advance hardware, invalidate a generation, send a prepared time extension | Leave applets, storage and crypto to the main loop |

## From boot to the first command

From the platform's `ck_device_main`, follow [`Boot::prepare` and
`Boot::run`](../../crates/ffi/src/runtime/device.rs). The board prepares once
with a fixed Provider. Boot can repeat mode selection after recovery. Starting
either USB or NFC consumes the startup owner.

The diagram follows a successful boot with the
relevant features enabled. [Boot policy](../platform/device.md) covers first
provisioning, failures and settings changes.

```mermaid
flowchart TD
    A["Read boot flags, select mode and clock"] --> B["Mount storage and install Core"]
    B --> C{"NFC policy changed?"}
    C -->|Yes| D["Repeat mode selection"]
    C -->|No| E["Finish board startup"]
    D --> E
    E -->|USB| F["Enumerate and service resets"]
    F --> G["Switch clock and run self-checks"]
    G --> H["Service resets and sample presence"]
    H --> I["Poll HID, CCID, keyboard, WebUSB"]
    I --> H
    E -->|NFC| J["Bind RF frame, then enable IRQ"]
    J --> K["Poll NFC session in a loop"]
```

Enumeration can require cleanup before USB is ready. Calling
[USB service](../../crates/ffi/src/entry.rs) during that wait allows the host
to configure endpoints without dispatching commands before the self-checks.
A running dual-interface device changes transport through a board reset.

## What a borrow protects

| Resource | Who holds it | When it can be reused |
| --- | --- | --- |
| [Core](../../crates/ffi/src/entry/engine.rs) and platform | One foreground call through the installed Provider | After the callback returns. Session state can persist between calls. |
| [USB controller and WebUSB state](../../crates/ffi/src/transport/usb.rs) | IRQ dispatch or masked `Bus` access | End the state borrow before a nested controller query, driver callback or Core entry. |
| [CCID](../../crates/ffi/src/transport/ccid/mod.rs) and [WebUSB](../../crates/ffi/src/transport/webusb.rs) response bytes | The admitted owner, then the IN endpoint | After completion or hardware cancellation. CCID control replies use a separate array. |
| [HID reports](../../crates/ffi/src/transport/hid/link.rs) | Foreground command or progress control path | Control and command reports are distinct. Keep each submitted report immutable until IN releases it. |
| [NFC](../../crates/ffi/src/transport/nfc.rs) frame and APDU | Chip I/O lends the RF frame to the decoder. The foreground owns the APDU. | Return the frame before handling its event. Keep reply bytes available for retransmission. |

The [USB mask](../../crates/ffi/src/transport/lock.rs) can nest. It excludes the
producer during a compound update, but two nested callers cannot both borrow
the same buffer mutably. `Bus`, HID `Turn` and `Foreground` constrain the
lifetime of each borrow. Their unsafe entry points still rely on the platform
to serialize execution and prevent synchronous reentry. Host tests provide
the same serialization.

[USB status queries](../../crates/ffi/src/transport/usb_io.rs) return only a
boolean with the interrupt mask restored. An idle observation cannot reserve
a buffer. Submission checks the mailbox generation under the mask again.

Reset and WebUSB queries copy flags under the USB mask and release the
controller borrow before reading the snapshot. The HID poller can finish a
reply and start a new command in one turn. Before the new command borrows
staging, `Scratch::begin` checks WebUSB and CCID under one USB mask.
Only a complete CBOR message requests the Core workspace. A long PING
can use PKE without borrowing that workspace.
CCID checks and releases a completed WebUSB session in one masked operation.

A relaxed atomic load answers a single question such as "is a packet queued?"
It grants no access to the bytes. Check the generation, copy the packet and
arrival tick, wipe the mailbox and rearm OUT under the same mask. A packet
arriving after an empty snapshot waits for the next poll.

[`Wink`](../../crates/platform-api/src/contracts/device.rs) stores an active flag
and a full-width start tick. Only the foreground updates or samples them.
An off interval still belongs to WINK. At expiry the foreground returns the LED
to idle policy once. A touch clears WINK before the board samples presence.

## Authorization and resource lifetime

The [runtime owner](../../crates/core/src/runtime/engine.rs) routes commands.
It cannot establish whether a token is valid or a buffer is free. Check each
lifetime separately.

- The CTAP applet holds one authorization session and the link, HID or APDU,
  that established it. `Session::revoke` ends it by erasing every state that a
  later command could resume. Use needs no generation check. Only the
  foreground revokes.
- A native `HidLease` identifies one loan of the shared workspace. The parser
  reserves a free generation after checking chains, replies, PASS output and
  each applet's `retained` policy. A failed staging read closes that loan.
  Successful parsing of the transport frame releases PKE before committing
  the handoff and executing CTAP, including CTAP command errors. A response
  can be read only in the response phase. Closing consumes the matching lease.
- An endpoint generation identifies the hardware transfer. An IRQ can
  invalidate it while Core is busy. Block new work until foreground reset
  service has retired the affected state. Keep IN bytes until completion or
  controller cancellation even if the authorization has expired.

| Foreground event | CTAP authorization and cursors | Workspace and response | Other APDU grants |
| --- | --- | --- | --- |
| Same-link CTAP command | Check command rules and deadlines | Acquire for this command | Follow selected applet policy |
| New HID CID, INIT or control traffic | Preserve | Apply framing rules. Long PING or WINK may need staging only | Preserve |
| APDU to native HID commit | Revoke an APDU session before CTAP execution. Preserve a HID session | Use reserved parser, then response lease | Retain idle card context |
| Native HID to APDU commit | Preserve, but abort an unfinished largeBlob upload | Require native lease closed | Restore retained context unless revoked |
| CTAP command over APDU | Revoke a HID session before CTAP execution | Acquire for this command | Follow selected applet policy |
| SELECT of another applet | Revoke an APDU session. Preserve a HID session | Close the old applet and wipe | Reset the old applet |
| Busy, foreign owner or refused reservation | Preserve | Preserve current chain, source and loan | Preserve |
| HID `SET_INTERFACE` with any owner | Revoke even after APDU restoration | Close native loan only. Preserve APDU GET RESPONSE | Preserve |
| Reset of retained APDU interface during HID | Keep current native session until handoff | Finish native loan first | Mark revoked now, reset before next APDU |
| USB bus reset or reconfiguration | Revoke | Cancel affected endpoint transfers and reset Core | Reset |
| Accepted CCID slot power change or new NFC activation | Revoke with card session | Retire old card input and reply | Reset |

An APDU GET RESPONSE drains a result already authorized for that APDU.
GetNextAssertion and enumeration instead request **new** results. A HID
reset must block these operations even when the APDU result remains readable.
See [CTAP session rules](../applets/ctap.md#ownership-and-streaming).

### Long-lived RAM and resource inventory

Update this table and the [registry](../../crates/core/src/runtime/registry.rs)
when adding state that survives an entry point. An applet must declare any
shared backing retained after its last response byte. See [buffer owners](#what-a-borrow-protects)
for the separate lifetime of endpoint buffers and NFC retransmissions.

| State and creator | Check before use | Retirement and cleanup |
| --- | --- | --- |
| ClientPIN agreement, token, RP binding and clocks | A live key for decapsulation. Token lifetime, permissions, scope and MAC | `Session::revoke` wipes the private owner. Expiry and consumption apply the token rules |
| GetAssertion candidates, client hash and prepared hmac-secret | `IdleWindow` checks inactivity. Check remaining count and UV token lifetime | `Assertion::clear` on abandonment, error or revocation. Refresh after successful signing |
| Credential Management RP and credential cursors | Check token expiry before cursor mode | Replace `Cursor` on incompatible command, expiry, failure or revocation |
| largeBlob upload, digest and checksum | Offset zero acquires a storage stage. Check token if required, offset and length | Commit after checksum validation. `abort_blob` aborts digest and stage on failure, revocation or the next APDU handoff. Both paths wipe upload secrets |
| makeCredential pending resident registration and signing seed | Only the executing command may publish after preparation and cancellation checks | `pending_registration.finish` commits or aborts before first output. `Applet::close` aborts unpublished work and closes the stream |
| PIN failure counts and presence attempts | ClientPIN checks durable and power-cycle limits. Applets consume presence for the current operation | Transport resets never replenish retries. Successful verification restores retries. Consume the attempt before PASS output |
| ADMIN PIN grant and transaction | ADMIN verification sets the grant. Check it on privileged commands | Registry session reset clears the grant and aborts the transaction. A native loan preserves it |
| PIV PIN, management challenge, management grant and touch cache | VERIFY and GENERAL AUTHENTICATE set state. Check mode, key policy and time | `auth_clear`, PIN policy and deselection retire state |
| PIV SM2 agreement and pending key stream | Check slot and phase. Agreement retains workspace even after reply. Stream holds input or response | `clear_agreement`, `close_external` and deselection wipe backing and retire pending publication |
| OpenPGP VERIFY grants, touch cache, import and certificate position | Check key role, touch policy, selected occurrence and active chain or response | `abort_transaction` closes staging. Reset or selection loss retires grants and touch state |
| OATH SELECT challenge, verification, page and cursor | Check validation and current operation before continuing | `Oath::reset` wipes command and resets authentication and response state |
| NDEF selected file and write offset | SELECT and UPDATE establish file, permissions and bounds | Abort write on chain failure. Poweroff or selection loss drops the selector |
| PASS queued keyboard output | Touch flow checks configuration, presence and busy state | Drain on delivery. Inhibit and erase on reset |
| APDU chain, parser, response source and shared crypto backing | Engine checks owner, active frame, remaining bytes and backing variant | Abort input and close source on replacement, failure or reset. Release primitives before wiping shared memory |
| HID or NFC staged PKE bytes | Exclusive acquisition even for the same owner. Only a live staging loan permits access | Clear before matching release on completion or abort. Clear ends access |
| Unpublished storage stage | Only successful begin or batch reservation permits append, commit or abort | Commit or abort before reuse. A refused acquisition leaves the original stage intact |

## USB endpoint ownership

A [`Pipe`](../../crates/ffi/src/transport/usb.rs) identifies one endpoint number.
The controller has separate IN and OUT banks for that number. Only data pipes
can be rearmed by the class receive entry point. EP0 belongs to control traffic.

| Event | Who changes EP0 | Class traffic |
| --- | --- | --- |
| Startup | The driver starts, then Core opens both banks before enabling IRQs. | Wait for configuration and cleanup. |
| Hardware bus reset | The controller restores EP0. Core leaves the banks and address alone. | Invalidate mailbox generations and defer cleanup. |
| Software reset | Close both banks, set address zero, reopen both and rearm OUT. | Stop data pipes before releasing their buffers. |
| New SETUP | Replace both banks to start a new control transfer. | Preserve unrelated transfers unless the request resets them. |
| Early OUT status during a control read | Retire only the outstanding IN transfer. | Keep the data pipes running. |

### EP0 reply lifetime

The buffered Rust API copies descriptors into the caller's array. The device
uses the same request decoder with a smaller writable buffer. Configuration,
HID descriptors and the empty CTAPHID report live in Flash. Device and string
descriptors use the local buffer. Discovery replies are generated a packet at
a time. A WebUSB reply keeps its separate session lease.

```mermaid
sequenceDiagram
    participant H as Host
    participant B as USB controller
    participant F as Driver FIFO
    H->>B: SETUP
    B->>B: Retire previous banks and select source
    loop Each IN packet, including a required ZLP
        B->>F: Copy up to 16 bytes synchronously
        F-->>B: IN completion
    end
    B->>B: Release source and await status
    H->>B: OUT status
```

A new SETUP, early status or reset can interrupt the loop. No FIFO write
retains a Rust slice. A driver that defers reading the pointer would break
this contract, including the keyboard wipe below.

### Keyboard press and release

The foreground checks the keyboard epoch while USB is masked. The driver
copies one press report synchronously. Before restoring interrupts the bus
replaces the cursor with the static neutral report. The caller can then wipe
its source. The controller keeps a separate copy for GET_REPORT until the
press is acknowledged or the interface resets. An EP0 read fits in a single
packet, so its temporary copy is wiped as soon as the FIFO write returns.

The first EP1 completion clears the press and sends the neutral report.
The second completion releases the endpoint. An idle deadline cannot insert
a report between them. A refused initial write leaves the foreground report
pending for a retry in the same epoch.

## CCID command and reset

[WebUSB admission](../../crates/ffi/src/transport/webusb.rs) tracks three
states. The first accepted OUT packet reserves the shared buffer. Only a
valid APDU commits the session. A malformed first command may return an
error but cannot replace the previous card context.

A complete CCID header reserves RX under the USB mask and blocks new
WebUSB commands. A valid short APDU or power request checks ownership
again before commit. If Core can yield, release the completed WebUSB
reservation under the mask. Outside the mask, reset Core only for a
committed WebUSB session. Refused CCID replies use the independent control
buffer. Execution, timeout and reset release CCID RX.

A completed WebUSB IN leaves a pending wipe, even if a superseding SETUP
drops an uncommitted reservation. Every successful CCID takeover consumes
that wipe before writing the reply. Later WebUSB service must leave all
CCID IN packets intact. If the driver refuses the OUT status packet, cancel
the queued transfer before dispatch and keep any previous card selection.
Malformed OUT packets follow the same rule, including stray data on an
empty command. A CCID control ABORT becomes visible only after the driver
accepts its status packet, while the USB interrupt is still masked.

A **mailbox epoch** advances when a class resets. It identifies the
controller state that admitted a command. The CCID poll keeps the epoch it
validated in `service_reset`. Substituting a newer one after a reset could make
an old reply appear current. A CCID interface reset can leave WebUSB
configured. Both RX admission and commitment check the original epoch and
control ABORT under the mask before changing WebUSB ownership. After arming
the extension timer, the foreground checks again before dispatch. A reset
during an executing APDU invalidates the reply and cannot undo the command.

```mermaid
sequenceDiagram
    participant U as USB IRQ
    participant M as CCID mailbox
    participant F as Foreground
    participant C as Core
    U->>M: Queue OUT bytes and arrival tick
    F->>M: Take packet with expected epoch g
    M-->>F: Bytes and receive tick
    F->>M: Recheck g under mask to reserve CCID RX
    F->>M: Recheck g under mask to commit complete APDU
    F->>M: Arm extension timer and check g before dispatch
    F->>C: Execute outside USB mask
    opt Endpoint resets during execution
        U->>M: Stop old transfer and advance epoch
    end
    C-->>F: Return response
    F->>F: Release CCID RX reservation
    F->>F: Check epoch g before submitting
    alt Epoch changed
        F->>F: Drop result and defer reset cleanup
    else Epoch still current
        F->>M: Recheck g and submit under mask
        opt IN accepted
            M-->>U: Lend response bytes
            U-->>M: Release IN after last packet
            F->>M: Retire reply on later poll
        end
    end
```

A masked copy accepts either a full mailbox packet with its arrival tick
or a complete slot-status header during HID progress. No callback can run
while the copy borrows RX. Reply submission consumes a static output loan
so a stack slice cannot become a controller cursor.

The last epoch check, ABORT handling and hardware handoff share one critical section.
A busy endpoint leaves the reply queued for retry. A final zero-length packet
also holds the IN buffer. A timeout alone cannot release bytes. The driver
must first stop the transfer. See [CCID admission](ccid.md) and
[USB timeouts](../platform/device.md#usb-ownership-and-resets).

A bus reset or configuration change also advances a **global generation**.
`entry::usb::service` snapshots it, services WebUSB, HID, CCID and keyboard
resets in order, then calls `service_complete`. A second reset during cleanup
invalidates that snapshot. Configured OUT banks can already acknowledge packets.
The IRQ copies the first CCID or HID packet into the new mailbox and holds its
FIFO. Only a successful acknowledgement enables consumption and rearms empty
banks. A subsequent reset discards the entire superseded generation.

Repeating `SET_CONFIGURATION(1)` clears HALT and resets the data toggle on both
directions of every installed data endpoint. Existing mailbox generations,
IN transfers and applet sessions survive. An interface-only reset leaves
unrelated transfers active.

## Progress while Core is busy

```mermaid
sequenceDiagram
    participant F as Foreground
    participant C as Core
    participant P as Progress
    participant U as USB mailboxes
    F->>C: Execute one command
    loop While waiting for the user
        C->>P: Service transports
        alt HID owns Core
            P->>U: Handle only CCID slot status
            P->>U: Check CANCEL and KEEPALIVE
        else CCID or WebUSB owns Core
            P->>U: Handle competing HID headers
            P->>U: Check APDU transport
        end
        P-->>C: Return without entering Core
    end
    C-->>F: Finish or cancel
    F->>F: Resume normal cleanup and admission
```

The HID command turn carries the installed Provider. The link lends a captured
input report and a separate writable output report directly to the command.
The raw pointer entry point is reserved for external callers. No link borrow
survives entry into Core, which may call progress before the command returns.

[HID progress](../../crates/ffi/src/transport/hid/link.rs) has a `Turn<()>`
without the command Provider. It cannot start a second applet operation.
A queued CCID power request must survive the wait. During a WebUSB call,
an IRQ can invalidate execution, but only the foreground can clear the
borrowed input. Failed publication schedules cleanup. A superseding SETUP
can abort a byte transfer without revoking an earlier selection.

The HID input records its backing only after acquisition succeeds. Closing
inline input wipes the local bytes without releasing hardware. Closing a
staged input also clears and releases the PKE workspace once. This decision
uses the same storage tag that selects the read path.

## HID OUT across a reset

[HID I/O](../../crates/ffi/src/transport/hid/io.rs) has one input mailbox.
An IRQ publishes the arrival tick with a complete report. Progress can inspect
just the header while another command owns Core. The controller can reset
between that inspection and consumption.

```mermaid
sequenceDiagram
    participant I as USB IRQ
    participant M as HID mailbox
    participant P as Progress
    I->>M: Queue report and arrival tick
    P->>M: Peek header for epoch g under mask
    M-->>P: Return header bytes and release mask
    opt Reset before consumption
        I->>M: Advance epoch and discard old report
        I->>M: A later arrival may belong to the new epoch
    end
    P->>M: Consume for epoch g under mask
    alt Epoch still matches
        M->>M: Wipe consumed report
    else Epoch changed
        M->>M: Preserve the current mailbox
    end
    M-->>P: Rearm only if empty and ready
```

A retained report stays queued for normal polling. A full command poll copies
the report and its tick together, wipes the mailbox and rearms reception
before invoking the command. The output buffer has an independent IN lease.

## NFC frame and waiting-time extension

On a dual-interface product, NFC startup stops USB before reusing the CCID
receiver for the RF frame and the shared response allocation for the APDU.
The two buffers have different lifetimes. The chip may receive another
frame while the previous APDU reply is still needed for retransmission.
A contactless-only build provides separate backing for each.

`with_session` borrows the entire APDU allocation once per foreground turn.
The decoder can reborrow only its short frame. Reset wipes the full
allocation, including any tail used by CCID or WebUSB. The borrow ends when
the turn returns. The bytes remain reserved for NFC until the boot selector
releases the RF binding with both controllers stopped.

```mermaid
sequenceDiagram
    participant R as Reader
    participant I as NFC I/O
    participant S as Session
    participant C as Core
    R->>I: Complete RF frame
    S->>I: Take frame under chip lock
    S->>S: Decode outside the lock
    S->>I: Return frame and check epoch
    S->>I: Begin execution and arm WTX timer
    S->>C: Dispatch APDU with chip lock released
    opt Slow command
        I->>R: Timer requests extra waiting time
    end
    C-->>S: Return reply once
    S->>I: Stop timer and mark computed
    opt WTX echo still pending
        R-->>I: Echo waiting-time extension
    end
    alt Execution valid and RF turn available
        S->>I: Submit next response block
        I-->>R: Transmit
    else Field loss or invalid generation
        S->>S: Reset link and discard pending response
    end
```

The timer and IRQ borrow only chip I/O. The foreground keeps the session
and APDU while the chip lock is released. A pending echo delays transmission.
Polling [complete_execution](../../crates/transport/src/nfc_io.rs) again
must never repeat the applet operation. See [RF recovery](../platform/nfc.md).

## Where to test changes

Run `python3 tests/test_rust_transports.py` from the Core root. The
[testing guide](../testing/README.md) covers the native suites and profiles.

| Change | Regression to inspect |
| --- | --- |
| Boot, mode, settings | [Device fixtures](../../crates/ffi/src/runtime/device/tests.rs) exercise mode resampling, recovery and LED updates. |
| Epoch or response lifetime | [CCID arrivals and slot status](../../crates/ffi/src/transport/ccid/io/tests.rs) inject a reset, a new packet and a failed submission. |
| Controller reentry | [USB lifecycle](../../crates/ffi/src/transport/usb/tests.rs), [WebUSB timeout](../../crates/ffi/src/transport/usb/tests/web.rs) and [HID progress](../../crates/ffi/src/transport/hid/link/tests.rs) check nested operations. |
| RF or timer callbacks | [NFC fixtures](../../crates/ffi/src/transport/nfc/tests.rs) cover frame loans, WTX, reset and presence during execution. |

Host injection checks ordering. Measure interrupt latency and peak stack use
on the target board when changing these paths.
