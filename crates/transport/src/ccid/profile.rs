// SPDX-License-Identifier: Apache-2.0
//! Single-slot short-APDU card contract shared by both products.
use super::Policy;
use canokey_protocol::ccid::*;

/// CanoKey card identity, USB-ICC power control and read-only parameters.
/// ICC power commands reset the application owner. As in the CanoKey card, a
/// complete short APDU can activate an inactive logical slot; application
/// selection and authentication remain enforced by the serialized backend.
pub struct ShortApdu;
impl Policy for ShortApdu {
    const ATR: &'static [u8] = ATR;
    const PARAMETERS: &'static [u8] = T1;
    const SUCCESS_ERROR: u8 = SUCCESS_ERROR;
    const WRITE_PARAMETERS: bool = false;
    fn validate(header: &[u8; HEADER], receive_error: u8) -> u8 {
        let command = header[0];
        if header[SLOT_OFFSET] != 0 {
            return BAD_SLOT;
        }
        match command {
            POWER_ON | POWER_OFF | SLOT_STATUS | GET_PARAMETERS | ABORT => {
                if payload_length(header) != 0 {
                    return BAD_LENGTH;
                }
            }
            TRANSFER if receive_error == 0 => {}
            _ => return receive_error,
        }
        // ICCD 1.0 Tables 6.1-2, 6.1-4 and 6.1-6. Only PowerOn permits
        // 0x01 at byte 7. Keep legacy automatic selection (0x00) there.
        // Short XfrBlock has no BWI override or CCID-level chaining.
        let specific = header[SPECIFIC_OFFSET];
        if specific != 0 && !(command == POWER_ON && specific == ICCD_POWER_ON_RESERVED) {
            BAD_POWER
        } else if header[8] != 0 {
            BAD_RFU2
        } else if header[9] != 0 {
            BAD_RFU3
        } else {
            receive_error
        }
    }
}
