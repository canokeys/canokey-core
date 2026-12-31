# NDEF

CanoKey exposes an NFC Forum Type 4 NDEF application. The factory default
permits reads and writes without authentication, as on a writable Type 4 tag.
A nearby reader can replace the URI with a phishing link, and repeated writes
consume Flash endurance.

The NDEF file is 1024 bytes, including the two-byte big-endian message length.
Storage keeps the written prefix (1 to 1024 bytes). Reads past the prefix
return zeros and writes past it fill the gap with zeros.

On empty storage, installation writes the default 15-byte Capability Container
(CC) first, then the initial URI. If only the default CC exists, startup adds
the missing URI. Any other incomplete pair or invalid record length stops
installation without overwriting data or resetting permissions.

The Capability Container's read and write access bytes are at offsets 13 and
14. A value of `0x00` permits access without authentication. A value of
`0xff` denies the corresponding access.

With ADMIN and NDEF enabled in the build, select ADMIN and verify its PIN in
the same session. Send ADMIN INS `0x08` without a data field, using
P1 `0x01` and P2 `0x00` to make NDEF read-only. P1 `0x00` restores
write access. The command changes only the write access byte.

Factory reset restores the default writable Capability Container and the
initial HTTPS URI for `canokeys.org`.
