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
the workspace, `Scratch::begin` checks WebUSB, CCID and Core under one mask.
CCID checks and releases a completed WebUSB session in one masked operation.

A relaxed atomic load answers a single question such as "is a packet queued?"
It grants no access to the bytes. Check the generation, copy the packet and
arrival tick, wipe the mailbox and rearm OUT under the same mask. A packet
arriving after an empty snapshot waits for the next poll.

[`Wink`](../../crates/platform-api/src/contracts/device.rs) stores an active flag
and a full-width start tick. Only the foreground updates or samples them.
An off interval still belongs to WINK. At expiry the foreground returns the LED
to idle policy once. A touch clears WINK before the board samples presence.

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

## CCID command and reset

[WebUSB admission](../../crates/ffi/src/transport/webusb.rs) distinguishes borrowing
a completed session from replacing it. HID can borrow without revoking selection.
For a CCID transfer header, the foreground reserves CCID RX under the USB mask
without releasing the previous owner; new WebUSB commands wait until that
reservation ends. A complete short APDU or power request repeats the ownership
check before commit. A free bus needs no reset. A completed session can yield
only if Core has no retained workspace. Release the old WebUSB reservation under
the same mask, then drop the mask and reset Core. Otherwise reject the request
as busy. APDU preparation finishes before reply storage selection: only a
committed transfer uses the shared allocation, while other replies use the
independent control buffer. Execution, timeout and reset release CCID RX.

An **epoch** is a counter incremented when a class resets. It identifies the
controller state that admitted a command. The CCID poll keeps the epoch it
validated in `synchronize`. Substituting a newer one after a reset could make
an old reply appear current.

```mermaid
sequenceDiagram
    participant U as USB IRQ
    participant M as CCID mailbox
    participant F as Foreground
    participant C as Core
    U->>M: Queue OUT bytes and arrival tick
    F->>M: Take packet with expected epoch g
    M-->>F: Bytes and receive tick
    F->>F: Assemble header and reserve CCID RX
    F->>F: Commit complete APDU and select reply storage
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

The last epoch check and the hardware handoff share one critical section.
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
The two buffers have different lifetimes. A contactless-only build provides
separate backing for each.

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
