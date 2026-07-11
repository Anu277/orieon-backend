"""Updated auth schemas with device fingerprinting support."""

from typing import Optional
from pydantic import BaseModel, EmailStr, Field, field_validator


class DeviceInfo(BaseModel):
    """Basic device information (system specs)."""
    device_name: str = Field(default="", max_length=128)
    gpu_name: str = Field(default="", max_length=256)
    ram_mb: int = Field(default=0, ge=0, le=2_097_152)


class DeviceFingerprint(BaseModel):
    """Smart device fingerprinting with HMAC signature.

    Field names must match src-tauri/src/device_fingerprint.rs and
    core/hw_fingerprint.cpp exactly (bios_serial|cpu_model|machine_guid|
    system_uuid|baseboard_serial hash/HMAC message).
    """

    # Core stable identifiers (survive repairs)
    bios_serial: str = Field(default="", max_length=128)
    cpu_model: str = Field(default="", max_length=256)
    machine_guid: str = Field(default="", max_length=128)
    system_uuid: str = Field(default="", max_length=128)
    baseboard_serial: str = Field(default="", max_length=128)
    tpm_ek_hash: Optional[str] = Field(default=None, max_length=256)

    # HMAC signature for device ownership proof
    hardware_id_signature: str = Field(default="", max_length=256)
    hw_signature_timestamp: int = Field(default=0, ge=0)  # Unix seconds

    # Backward compat: user-friendly hardware ID
    hardware_id: str = Field(..., min_length=8, max_length=128)

    @field_validator("hardware_id")
    @classmethod
    def validate_hardware_id(cls, v: str) -> str:
        import re
        if not re.match(r'^[a-zA-Z0-9\-_]{8,128}$', v):
            raise ValueError("Invalid hardware_id format")
        return v


class SignupRequest(BaseModel):
    """Updated signup with device fingerprinting."""
    email: EmailStr
    password: str
    name: str = Field(..., min_length=1, max_length=128)
    country: str = Field(default="", max_length=2)

    # Device fingerprinting (new)
    device_fingerprint: DeviceFingerprint

    # System info
    device_info: DeviceInfo = DeviceInfo()

    # User preference
    personality: str = "friendly"  # friendly, genz, hype, witty, chill


class LoginRequest(BaseModel):
    """Updated login with device fingerprinting."""
    email: EmailStr
    password: str

    # Device fingerprinting (new)
    device_fingerprint: DeviceFingerprint

    # System info
    device_info: DeviceInfo = DeviceInfo()


class VerifyEmailRequest(BaseModel):
    """Verify email with OTP."""
    email: EmailStr
    code: str


class ForgotPasswordRequest(BaseModel):
    """Request password reset."""
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    """Reset password with token."""
    email: EmailStr
    token: str
    new_password: str
