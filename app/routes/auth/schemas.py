"""Pydantic request/response schemas shared across the auth route package."""

import re

from pydantic import BaseModel, EmailStr, Field, field_validator

# Bump this whenever the Terms of Service / Privacy Policy materially change,
# so existing users' recorded consent can be tracked against the version they agreed to.
CURRENT_TERMS_VERSION = "2026-07"


class DeviceInfo(BaseModel):
    device_name: str = Field(default="", max_length=128)
    gpu_name: str = Field(default="", max_length=256)
    ram_mb: int = Field(default=0, ge=0, le=2_097_152)  # max 2 TB


class DeviceFingerprint(BaseModel):
    """Device fingerprinting with HMAC signature for ownership proof.

    Field names/order must match src-tauri/src/device_fingerprint.rs and
    core/hw_fingerprint.cpp exactly — all three compute the same "|"-joined
    hash/HMAC message and must stay in lockstep.
    """
    bios_serial: str = Field(default="", max_length=128)
    cpu_model: str = Field(default="", max_length=256)
    machine_guid: str = Field(default="", max_length=128)
    system_uuid: str = Field(default="", max_length=128)
    baseboard_serial: str = Field(default="", max_length=128)
    tpm_ek_hash: str = Field(default="", max_length=256)
    hardware_id: str = Field(default="", min_length=0, max_length=128)
    hardware_id_signature: str = Field(default="", max_length=256)
    hw_signature_timestamp: int = Field(default=0)
    # Rust-computed HMAC over the raw components (anti-tamper, new clients only)
    client_signature: str = Field(default="", max_length=256)
    client_sig_timestamp: int = Field(default=0)

    @field_validator("hardware_id")
    @classmethod
    def hardware_id_format(cls, v: str) -> str:
        import re
        if not re.match(r'^[a-zA-Z0-9\-_]{8,128}$', v):
            raise ValueError("Invalid hardware_id format")
        return v


class SignupRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., max_length=128)
    name: str = Field(..., min_length=1, max_length=128)
    avatar_url: str = Field(..., min_length=1, max_length=500)
    country: str = Field(default="", max_length=2)
    device_fingerprint: DeviceFingerprint = DeviceFingerprint()
    device_info: DeviceInfo = DeviceInfo()
    personality: str = "friendly"  # friendly, genz, hype, witty, chill
    terms_accepted: bool = False


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., max_length=128)
    device_fingerprint: DeviceFingerprint = DeviceFingerprint()
    device_info: DeviceInfo = DeviceInfo()


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    code: str = Field(..., max_length=32)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class GenerateDeviceSignatureRequest(BaseModel):
    hardware_id: str = Field(..., min_length=8, max_length=128)


class GenerateDeviceSignatureResponse(BaseModel):
    signature: str
    timestamp: int


class WebLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., max_length=128)


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., max_length=512)
    new_password: str = Field(..., max_length=128)


class VerifyResetCodeRequest(BaseModel):
    email: str = Field(..., max_length=255)
    code: str = Field(..., max_length=32)


class UpdateDeviceNameRequest(BaseModel):
    device_id: str = Field(..., max_length=128)
    device_name: str = Field(..., max_length=128)


class SaveBenchmarkRequest(BaseModel):
    hardware_id: str
    benchmark_data: dict


class SkipDeviceNameRequest(BaseModel):
    device_id: str


class UpdateNameRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)


class UpdateAvatarRequest(BaseModel):
    avatar_url: str = Field(..., min_length=1, max_length=500)


class UpdatePersonalityRequest(BaseModel):
    personality: str


class LicenseStatusRequest(BaseModel):
    hardware_id: str = ""


class MarkWebNotifRequest(BaseModel):
    notification_ids: list[str]


class DeviceRemovalRequestBody(BaseModel):
    device_id: str
    reason: str = Field(..., min_length=10, max_length=1000)
