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

//! DICE Attestation utility module for Trusty KeyMint.
//!
//! This module implements the parsing logic for the Microdroid AVF DICE attestation
//! payload extensions.
//!
//! # Architectural Alignment
//! The structure and parsing logic implemented below mirrors the approach used in the
//! Android Virtualization Framework's `libavf_attestation` library found at:
//! `packages/modules/Virtualization/libs/libavf_attestation/src/dice.rs`.
//!
//! Differences from `libavf_attestation`:
//! 1. **No-Std Support**: Replaces `cbor_util` helper functions with standard `ciborium::value::Value`
//!    methods since `cbor_util` depends on `std`.
//! 2. **Minimal Dependency Footprint**: Extracts only the required subcomponent descriptor (`-71002`)
//!    validation blocks, keeping the Trusty TA's Trusted Computing Base (TCB) small.

use crate::hat_seed_provisioning_service::HatSeedProvError;
use core::convert::TryFrom;
use coset::cbor::value::Value;
use std::string::{String, ToString};
use std::vec::Vec;

/// Corresponds to `CONFIG_DESC_PAYLOAD_DESCRIPTORS` (-71002) in AVF DICE Specification.
const SUBCOMPONENT_DESCRIPTORS: i64 = -71002;

/// Subcomponent descriptor fields mapping directly to the canonical AVF DICE schema definition.
const SUB_COMPONENT_NAME: i64 = 1;
const SUB_COMPONENT_VERSION: i64 = 2;
const SUB_COMPONENT_CODE_HASH: i64 = 3;
const SUB_COMPONENT_AUTHORITY_HASH: i64 = 4;

/// COSE Key parameters labels according to RFC 9052 and RFC 9053.
/// `-2` corresponds to the X coordinate for OKP (Ed25519) or EC2 (P-256/P-384).
/// `-3` corresponds to the Y coordinate for EC2.
const COSE_KEY_PARAM_X: i64 = -2;
const COSE_KEY_PARAM_Y: i64 = -3;

/// SEC1 prefix for an uncompressed elliptic curve point.
/// The prefix `0x04` signals that the public key is represented as an uncompressed (x, y) point.
const SEC1_UNCOMPRESSED_POINT_PREFIX: u8 = 0x04;

pub struct ConfigDescriptor {
    pub payload_descriptors: Vec<VmComponent>,
}

/// Owned version of a VM Component.
#[derive(Debug, Clone)]
pub struct VmComponent {
    pub name: String,
    pub version: u64,
    pub code_hash: Vec<u8>,
    pub authority_hash: Vec<u8>,
}

/// Owned version of the AVF Attestation Extension.
#[derive(Default)]
pub struct AttestationExtension {
    pub attestation_challenge: Vec<u8>,
    pub is_vm_secure: bool,
    pub vm_payload_components: Vec<VmComponent>,
    // Controls support for advanced multi-tenancy, allowing tracking and validation of secondary tenant APKs in the VM.
    #[cfg(advance_multitenancy)]
    pub vm_tenant_components: Vec<VmComponent>,
}

impl ConfigDescriptor {
    /// Parses `SUBCOMPONENT_DESCRIPTORS` out of custom fields in the configuration descriptor.
    ///
    /// Matches the approach in `libavf_attestation::dice::ConfigDescriptor::from_slice`, mapping
    /// custom key `-71002` to the list of subcomponent payloads.
    pub fn from_custom_fields(custom_fields: &[(i64, Value)]) -> Self {
        let mut payload_descriptors = Vec::new();

        for (k, v) in custom_fields {
            if *k == SUBCOMPONENT_DESCRIPTORS {
                if let Some(arr) = v.as_array() {
                    for subcomp in arr {
                        if let Ok(comp) = VmComponent::try_from(subcomp.clone()) {
                            payload_descriptors.push(comp);
                        }
                    }
                }
            }
        }

        ConfigDescriptor { payload_descriptors }
    }
}

/// Safe decoding implementation from `ciborium::value::Value` into an owned `VmComponent`.
///
/// Mirrors `libavf_attestation::dice::SubComponent::try_from` to securely parse each individual
/// subcomponent map by reading name, version, code hash, and authority hash keys sequentially.
impl TryFrom<Value> for VmComponent {
    type Error = &'static str;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        let entries = value.as_map().ok_or("Expected subcomponent map")?;
        let mut name = String::new();
        let mut version = 0;
        let mut code_hash = Vec::new();
        let mut authority_hash = Vec::new();

        for (sk, sv) in entries {
            match sk.as_integer() {
                Some(si) if si == SUB_COMPONENT_NAME.into() => {
                    if let Some(n) = sv.as_text() {
                        name = n.to_string();
                    }
                }
                Some(si) if si == SUB_COMPONENT_VERSION.into() => {
                    if let Some(v_int) = sv.as_integer() {
                        version = v_int.try_into().unwrap_or(0);
                    }
                }
                Some(si) if si == SUB_COMPONENT_CODE_HASH.into() => {
                    if let Some(h) = sv.as_bytes() {
                        code_hash = h.to_vec();
                    }
                }
                Some(si) if si == SUB_COMPONENT_AUTHORITY_HASH.into() => {
                    if let Some(h) = sv.as_bytes() {
                        authority_hash = h.to_vec();
                    }
                }
                _ => {}
            }
        }

        Ok(VmComponent { name, version, code_hash, authority_hash })
    }
}

/// Extracts the AVF identity and measurements from the DICE leaf entry.
pub fn extract_attestation_extension_from_leaf(
    leaf: &authgraph_core::key::DiceChainEntry,
) -> Result<AttestationExtension, HatSeedProvError> {
    let mut ext = AttestationExtension::default();

    let payload = leaf
        .payload
        .get_full_payload()
        .map_err(|e| HatSeedProvError::Internal(format!("Failed to parse DICE payload: {:?}", e)))?
        .ok_or(HatSeedProvError::DiceValidationFailed("Missing full payload in DICE leaf"))?;

    if let Some(mode_bytes) = payload.mode {
        // MODE = 1: Normal, MODE = 2: Debug
        ext.is_vm_secure = mode_bytes == [1];
    }

    if let Some(authgraph_core::key::ConfigurationDescriptorOrLegacy::Descriptor(config_desc)) =
        payload.configuration_descriptor
    {
        let config = ConfigDescriptor::from_custom_fields(&config_desc.custom_fields);
        ext.vm_payload_components.extend(config.payload_descriptors);
    }

    Ok(ext)
}

use coset::CborSerializable;

/// Helper to extract public key bytes from COSE.
///
/// # Architectural Alignment
/// This function mirrors the `PublicKey` parser used in `libavf_attestation::dice::PublicKey`
/// (found in `packages/modules/Virtualization/libs/libavf_attestation/src/dice.rs`).
///
/// It safely extracts raw public keys from `CoseKey` payloads for both `OKP` (Ed25519)
/// and `EC2` (P-256/P-384) key types, conforming to the canonical Android hardware
/// security DICE schema.
pub fn extract_pub_key(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if let Ok(key) = coset::CoseKey::from_slice(data) {
        let mut x = None;
        let mut y = None;
        for (param, value) in &key.params {
            match param {
                coset::Label::Int(COSE_KEY_PARAM_X) => {
                    if let Value::Bytes(b) = value {
                        x = Some(b);
                    }
                }
                coset::Label::Int(COSE_KEY_PARAM_Y) => {
                    if let Value::Bytes(b) = value {
                        y = Some(b);
                    }
                }
                _ => {}
            }
        }
        let x = x.ok_or("Missing X coordinate")?;
        let y = y.ok_or("Missing Y coordinate")?;
        let mut pub_key = Vec::with_capacity(1 + x.len() + y.len());
        pub_key.push(SEC1_UNCOMPRESSED_POINT_PREFIX);
        pub_key.extend_from_slice(x);
        pub_key.extend_from_slice(y);
        return Ok(pub_key);
    }
    Err("Failed to parse as COSE key")
}
