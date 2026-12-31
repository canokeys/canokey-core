#!/bin/bash
# Install FIDO tools + patch fido2 python lib (runs every time)
set -e

PYTHON_BIN="${PYTHON_BIN:-python3}"

apply_patch_if_missing() {
  local marker="$1"
  local target_file="$2"
  local strip_level="$3"
  local directory="$4"
  local patch_file="$5"

  if grep -Fq -- "${marker}" "${target_file}"; then
    return 0
  fi
  if ! patch -p"${strip_level}" -s -N -V never --dry-run -d "${directory}" <"${patch_file}"; then
    echo "Patch does not apply cleanly: ${patch_file}" >&2
    return 1
  fi
  patch -p"${strip_level}" -s -N -V never -d "${directory}" <"${patch_file}"
}

pushd fido2-tests
apply_patch_if_missing 'def _bind_client' tests/conftest.py 1 . ../tests/pcsc/fido2_retry_ctap2_init.patch
apply_patch_if_missing 'connect(disposition=SCARD_LEAVE_CARD)' tests/conftest.py 1 . ../tests/pcsc/fido2_pcsc_selection.patch
apply_patch_if_missing '# Match the virtual reader transport' tests/conftest.py 1 . ../tests/pcsc/fido2_transport_aid.patch
apply_patch_if_missing '# Recover storage before selecting FIDO.' tests/conftest.py 1 . ../tests/pcsc/fido2_pcsc_reboot.patch
apply_patch_if_missing 'def reset_once(self)' tests/conftest.py 1 . ../tests/pcsc/fido2_usb_reset.patch
apply_patch_if_missing "'alg': SM2.ALGORITHM" tests/vendor/canokeys/test_sm2.py 1 . ../tests/pcsc/fido2_sm2_get_info.patch
if ! grep -Fq '# Rust grouped credential records' tests/vendor/canokeys/test_power_loss.py; then
  apply_patch_if_missing '# Rust atomic credential records' tests/vendor/canokeys/test_power_loss.py 1 . ../tests/pcsc/fido2_rust_atomic_records.patch
  apply_patch_if_missing '# Rust grouped credential records' tests/vendor/canokeys/test_power_loss.py 1 . ../tests/pcsc/fido2_rust_group_records.patch
fi
VENV_DIR="${PWD}/.venv"
if [ ! -x "${VENV_DIR}/bin/python" ]; then
  "${PYTHON_BIN}" -m venv "${VENV_DIR}"
fi
VENV_PYTHON="${VENV_DIR}/bin/python"
"${VENV_PYTHON}" -m pip install --upgrade pip setuptools wheel
tmp_requirements="$(mktemp)"
# This fido2-tests revision expects pqcrypto.verify() to return a boolean.
awk '
  /^pyscard([[:space:]]|$)/ { next }
  /^pqcrypto([[:space:]]|$)/ { print "pqcrypto==0.4.0"; next }
  { print }
' requirements.txt >"${tmp_requirements}"
"${VENV_PYTHON}" -m pip install -r "${tmp_requirements}"
rm -f "${tmp_requirements}"
# fido2==0.9.3 still imports smartcard.pcsc.PCSCContext, removed by newer pyscard.
"${VENV_PYTHON}" -m pip install "pyscard==2.0.7"
FIDO2_PACKAGE_DIR="$("${VENV_PYTHON}" - <<'PY'
from importlib.util import find_spec
from pathlib import Path

spec = find_spec("fido2")
if spec is None or spec.origin is None:
    raise SystemExit("python-fido2 is not installed")
print(Path(spec.origin).resolve().parent)
PY
)"
FIDO2_SITE_PACKAGES_DIR="$(dirname "${FIDO2_PACKAGE_DIR}")"
# Cached environments may still contain the old SM2 verifier. Restore the
# pinned package before applying all local patches to its sources again.
if grep -q '^    ALGORITHM = -54$' "${FIDO2_PACKAGE_DIR}/cose.py"; then
  "${VENV_PYTHON}" -m pip install --force-reinstall --no-deps 'fido2==0.9.3'
fi
echo "Fixing a bug in python-fido2 0.9.3"
if ! grep -q 'length=(size if offset == 0 else None)' "${FIDO2_PACKAGE_DIR}/ctap2/blob.py"; then
  blob_patch="$(mktemp)"
  cat >"${blob_patch}" <<'EOF'
--- fido2/ctap2/blob.py
+++ fido2/ctap2/blob.py
@@ -150,7 +150,7 @@
             self.ctap.large_blobs(
                 offset,
                 set=_set,
-                length=ln,
+                length=(size if offset == 0 else None),
                 pin_uv_protocol=pin_uv_protocol,
                 pin_uv_param=pin_uv_param,
             )
EOF
  apply_patch_if_missing 'length=(size if offset == 0 else None)' "${FIDO2_PACKAGE_DIR}/ctap2/blob.py" \
    0 "${FIDO2_SITE_PACKAGES_DIR}" "${blob_patch}"
  rm -f "${blob_patch}"
fi
if ! grep -q 'NFC CTAP failure SW=%02X%02X resp=%s' "${FIDO2_PACKAGE_DIR}/pcsc.py"; then
  pcsc_patch="$(mktemp)"
  cat >"${pcsc_patch}" <<'EOF'
--- fido2/pcsc.py
+++ fido2/pcsc.py
@@ -200,9 +200,10 @@
                 # NFCCTAP_GETRESPONSE
                 resp, sw1, sw2 = self._chain_apdus(0x80, 0x11, 0x00, 0x00)
 
             if (sw1, sw2) != SW_SUCCESS:
-                raise CtapError(CtapError.ERR.OTHER)  # TODO: Map from SW error
+                logger.error("NFC CTAP failure SW=%02X%02X resp=%s", sw1, sw2, b2a_hex(resp))
+                raise CtapError(CtapError.ERR.OTHER)
 
             return resp
 
         raise CtapError(CtapError.ERR.KEEPALIVE_CANCEL)
EOF
  apply_patch_if_missing 'NFC CTAP failure SW=%02X%02X resp=%s' "${FIDO2_PACKAGE_DIR}/pcsc.py" \
    0 "${FIDO2_SITE_PACKAGES_DIR}" "${pcsc_patch}"
  rm -f "${pcsc_patch}"
fi
apply_patch_if_missing 'class SM2(CoseKey)' "${FIDO2_PACKAGE_DIR}/cose.py" \
  1 "${FIDO2_PACKAGE_DIR}" ../tests/pcsc/fido2_SM2_COSE_key.patch
# The pinned verifier predates ES384 packed attestation.
apply_patch_if_missing 'class ES384(CoseKey)' "${FIDO2_PACKAGE_DIR}/cose.py" \
  1 "${FIDO2_PACKAGE_DIR}" ../tests/pcsc/fido2_es384_attestation.patch
"${VENV_PYTHON}" ../tests/pcsc/test_fido_pcsc_selection.py tests/conftest.py
popd

pushd libfido2/build
if command -v sudo >/dev/null 2>&1; then
  sudo make install
else
  make install
fi
popd
if command -v sudo >/dev/null 2>&1; then
  sudo ldconfig
else
  ldconfig
fi
