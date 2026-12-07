from __future__ import annotations
import base64
import hashlib
import hmac
import json
import logging
import re
import os
import secrets
import tarfile
import time
from typing import TYPE_CHECKING

from vacuula_server.constants import UPLOADS_DIR

if TYPE_CHECKING:
    from vacuula_server.handlers.router import RouterHandler

logger = logging.getLogger(__name__)

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
SAFE_SERIAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
# Gen3 upload ids are timestamps like 2026-05-23T17:21:45Z
SAFE_UPLOAD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_:.-]{0,63}$")
UPLOAD_TYPES = ("maps", "logs")
POLICY_TTL_S = 10 * 60
# Per-process key: a restart only invalidates uploads started before it.
_POLICY_KEY = secrets.token_bytes(32)


def _sign(policy: str) -> str:
    return hmac.new(_POLICY_KEY, policy.encode(), hashlib.sha256).hexdigest()


def is_valid_upload_target(serial, upload_type, upload_id) -> bool:
    return (isinstance(serial, str) and SAFE_SERIAL.fullmatch(serial) is not None
            and upload_type in UPLOAD_TYPES
            and isinstance(upload_id, str) and SAFE_UPLOAD_ID.fullmatch(upload_id) is not None)


def create_upload_policy(serial: str, upload_type: str, upload_id: str) -> tuple[str, str]:
    """Return (policy, signature) form fields for the robot to echo back, like an S3 presigned POST."""
    payload = {"serial": serial, "type": upload_type, "id": upload_id, "exp": int(time.time()) + POLICY_TTL_S}
    policy = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode("ascii")
    return policy, _sign(policy)


def verify_upload_policy(policy, signature) -> tuple[str, str, str] | None:
    """Return (serial, upload_type, upload_id) if we issued the policy and it hasn't expired."""
    if not isinstance(policy, str) or not isinstance(signature, str):
        return None
    if not hmac.compare_digest(_sign(policy).encode(), signature.encode()):
        return None
    # Contents were validated by upload_init before signing.
    payload = json.loads(base64.urlsafe_b64decode(policy))
    if payload["exp"] < time.time():
        return None
    return payload["serial"], payload["type"], payload["id"]

def parse_multipart_form_data(body: bytes, boundary: str) -> tuple[dict, bytes | None, str | None]:
    boundary_bytes = boundary.encode()
    parts = body.split(b'--' + boundary_bytes)
    form_data = {}
    file_data = None
    filename = None

    for part in parts[1:-1]:
        if not part.strip():
            continue
        try:
            header_end = part.find(b'\r\n\r\n')
            if header_end == -1:
                header_end = part.find(b'\n\n')
                headers_section = part[:header_end].decode('utf-8', errors='ignore')
                content = part[header_end+2:]
            else:
                headers_section = part[:header_end].decode('utf-8', errors='ignore')
                content = part[header_end+4:]
        except Exception:
            continue

        if content.endswith(b'\r\n'):
            content = content[:-2]
        elif content.endswith(b'\n'):
            content = content[:-1]

        disposition_match = re.search(r'name="([^"]+)"', headers_section)
        filename_match = re.search(r'filename="([^"]+)"', headers_section)

        if disposition_match:
            field_name = disposition_match.group(1)
            if filename_match:
                filename = filename_match.group(1)
                file_data = content
                form_data[field_name] = filename
            else:
                try:
                    form_data[field_name] = content.decode('utf-8')
                except Exception:
                    form_data[field_name] = content

    return form_data, file_data, filename


def s3_upload(req: RouterHandler) -> None:
    """POST / - S3 upload endpoint"""
    # Robots never send these; browsers always do, which blocks cross-site form posts.
    if req.headers.get("Origin") is not None or req.headers.get("Sec-Fetch-Site") is not None:
        logger.warning("Rejected S3 upload from browser, client %s", req.client_address)
        req.send_error_response(403, "Forbidden")
        return

    try:
        content_length = int(req.headers.get("Content-Length", 0))
    except ValueError:
        req.send_bad_request("Invalid Content-Length header")
        return
    if not 0 < content_length <= MAX_UPLOAD_BYTES:
        req.send_error_response(413, "Upload too large or empty")
        return

    body = req.read_data()
    if body is None:
        return

    content_type = req.headers.get('Content-Type', '')
    boundary_match = re.search(r'boundary=([^\s;]+)', content_type)
    if not boundary_match:
        logger.error("No boundary in Content-Type")
        req.send_bad_request("No boundary in Content-Type")
        return

    form_data, file_data, _ = parse_multipart_form_data(body, boundary_match.group(1))

    target = verify_upload_policy(form_data.get('policy'), form_data.get('signature'))
    if target is None:
        logger.error("Rejected S3 upload with missing, invalid or expired policy from %s", req.client_address)
        req.send_error_response(403, "Invalid or expired upload policy")
        return
    robot_serial, upload_type, upload_id = target

    if not file_data:
        logger.error("Missing file")
        req.send_bad_request("Missing file")
        return

    folder = UPLOADS_DIR / upload_type / robot_serial / upload_id
    # The robot's filename is never used, so don't trust it in a path.
    upload_file = folder / "upload.bin"

    try:
        os.makedirs(folder, exist_ok=True)
        with open(upload_file, 'wb') as f:
            f.write(file_data)
    except Exception:
        req.send_internal_error("Failed to save file")
        return

    # Extract maps only
    if upload_type == "maps":
        try:
            with tarfile.open(upload_file, 'r:gz') as tar:
                tar.extractall(path=folder, filter="data")
            os.remove(upload_file)
        except Exception:
            req.send_internal_error("Failed to extract file")
            return

    req.send_created()