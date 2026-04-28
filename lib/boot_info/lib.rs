/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use android_firmware::AndroidFirmwareInfo;
use core::ffi::CStr;
use kmr_wire::keymint::{BootInfo, VerifiedBootState};
use std::{num::ParseIntError, str::Utf8Error};
use thiserror::Error;
use vmm_obj::{GetVmmObjFailure, get_vmm_obj};
use zerocopy::FromBytes;

#[derive(Error, Debug)]
pub enum BootInfoError {
    #[error("Creating AndroidFirmwareInfo from bytes failed: {0}")]
    CreateAndroidFirmwareDataFailure(String),

    #[error("Fetching firmware data from kernel failed: {0:?}")]
    FetchFirmwareDataFailure(GetVmmObjFailure),

    #[error("Missing mandatory field: {0}")]
    MissingFieldFailure(String),

    #[error("Failed to parse patchlevel data: {0}")]
    PatchLevelFailure(#[from] ParseIntError),

    #[error("Failed to read AndroidFirmwareInfo field '{field}': {error:?}")]
    ReadFieldFailure { error: android_firmware::Error, field: String },

    #[error("Unknown device_state value: {0}")]
    UnknownDeviceState(String),

    #[error("Unknown verified_boot_state value: {0}")]
    UnknownVerifiedBootState(String),

    #[error("Failed to cast field '{field}': {error}")]
    HexCastFailure { error: Utf8Error, field: String },

    #[error("Field '{field}' contains invalid hex: {error}")]
    HexInvalidFailure { error: hex::FromHexError, field: String },
}

fn get_field<'a>(
    res: Result<Option<&'a CStr>, android_firmware::Error>,
    name: &str,
) -> Result<&'a CStr, BootInfoError> {
    res.map_err(|e| BootInfoError::ReadFieldFailure { error: e, field: name.to_string() })?
        .ok_or_else(|| BootInfoError::MissingFieldFailure(name.to_string()))
}

fn parse_hex_cstr(cstr: &CStr, name: &str) -> Result<Vec<u8>, BootInfoError> {
    let hex_str = cstr
        .to_str()
        .map_err(|e| BootInfoError::HexCastFailure { error: e, field: name.to_string() })?;

    hex::decode(hex_str)
        .map_err(|e| BootInfoError::HexInvalidFailure { error: e, field: name.to_string() })
}

fn extract_patchlevel(date: &str) -> Result<u32, BootInfoError> {
    let cleaned = date.replace('-', "");
    cleaned.parse::<u32>().map_err(BootInfoError::PatchLevelFailure)
}

fn parse_device_locked(info: &AndroidFirmwareInfo) -> Result<bool, BootInfoError> {
    let device_state_cstr = get_field(info.device_state(), "device_state")?;
    match device_state_cstr.to_bytes() {
        b"locked" => Ok(true),
        b"unlocked" => Ok(false),
        _ => Err(BootInfoError::UnknownDeviceState(format!("{:?}", device_state_cstr))),
    }
}

fn parse_vb_state(info: &AndroidFirmwareInfo) -> Result<VerifiedBootState, BootInfoError> {
    let vb_state_cstr = get_field(info.verified_boot_state(), "verified_boot_state")?;
    match vb_state_cstr.to_bytes() {
        b"green" => Ok(VerifiedBootState::Verified),
        b"yellow" => Ok(VerifiedBootState::SelfSigned),
        b"orange" => Ok(VerifiedBootState::Unverified),
        b"red" => Ok(VerifiedBootState::Failed),
        _ => Err(BootInfoError::UnknownVerifiedBootState(
            vb_state_cstr.to_string_lossy().into_owned(),
        )),
    }
}

fn parse_hex_field(
    res: Result<Option<&CStr>, android_firmware::Error>,
    name: &str,
) -> Result<Vec<u8>, BootInfoError> {
    let field_cstr = get_field(res, name)?;
    parse_hex_cstr(field_cstr, name)
}

/// Read the android firmware data from vmmobj service and construct a
/// BootInfo object suitable to set in keymint
pub fn boot_info_from_dt() -> Result<BootInfo, BootInfoError> {
    let android_firmware_data =
        get_vmm_obj(c"android,firmware").map_err(BootInfoError::FetchFirmwareDataFailure)?;

    let af = AndroidFirmwareInfo::ref_from_bytes(&android_firmware_data)
        .map_err(|e| BootInfoError::CreateAndroidFirmwareDataFailure(format!("{:?}", e)))?;

    Ok(BootInfo {
        device_boot_locked: parse_device_locked(af)?,
        verified_boot_state: parse_vb_state(af)?,
        verified_boot_hash: parse_hex_field(af.vbmeta_digest(), "vbmeta_digest")?,
        // vbmeta_public_key_digest is empty on desktop devices, but is set in
        // VM ref DT. So this prop is not forwarded from virtmgr, and
        // verified_boot_key is set here instead.
        verified_boot_key: vec![0u8; 32],
        boot_patchlevel: extract_patchlevel(desktop_trusty_build_params::VENDOR_SECURITY_PATCH)?,
    })
}
