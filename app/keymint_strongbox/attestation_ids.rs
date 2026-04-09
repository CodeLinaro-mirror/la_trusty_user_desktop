/*
* Copyright (C) 2025 The Android Open Source Project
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

//! Provides type conversions for attestation ID structures.
//!
//! This module defines the `AttestationIdsWrapper` type and implements
//! `From` traits to allow clean, idiomatic conversion between the
//! various attestation ID formats used in the system.

use crate::fake_sb::keymaster_attributes;
use alloc::vec::Vec;
use kmr_common::wire::{self, legacy};

/// A wrapper around `wire::AttestationIdInfo`.
///
/// This wrapper exists to implement the `From` traits, acting as a
/// central bridge for converting between different attestation ID
/// formats.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct AttestationIdsWrapper {
    wire_info: wire::AttestationIdInfo,
}

impl From<wire::AttestationIdInfo> for AttestationIdsWrapper {
    fn from(wire_info: wire::AttestationIdInfo) -> Self {
        Self { wire_info }
    }
}

impl From<AttestationIdsWrapper> for wire::AttestationIdInfo {
    fn from(wrapper: AttestationIdsWrapper) -> Self {
        wrapper.wire_info
    }
}

impl From<keymaster_attributes::AttestationIds> for AttestationIdsWrapper {
    fn from(mut attest_ids: keymaster_attributes::AttestationIds) -> Self {
        let brand = attest_ids.take_brand();
        let device = attest_ids.take_device();
        let product = attest_ids.take_product();
        let serial = attest_ids.take_serial();
        let imei = attest_ids.take_imei();
        let meid = attest_ids.take_meid();
        let manufacturer = attest_ids.take_manufacturer();
        let model = attest_ids.take_model();

        let imei2 = if attest_ids.has_second_imei() {
            attest_ids.take_second_imei()
        } else if cfg!(feature = "auto_second_imei") {
            kmr_common::tag::increment_imei(&imei)
        } else {
            Vec::new()
        };

        wire::AttestationIdInfo {
            brand,
            device,
            product,
            serial,
            imei,
            imei2,
            meid,
            manufacturer,
            model,
        }
        .into()
    }
}

impl From<AttestationIdsWrapper> for keymaster_attributes::AttestationIds {
    fn from(wrapper: AttestationIdsWrapper) -> Self {
        let mut attest_ids = keymaster_attributes::AttestationIds::new();
        let wire::AttestationIdInfo {
            brand,
            device,
            product,
            serial,
            imei,
            imei2,
            meid,
            manufacturer,
            model,
        } = wrapper.wire_info;

        if !brand.is_empty() {
            attest_ids.set_brand(brand);
        }
        if !device.is_empty() {
            attest_ids.set_device(device);
        }
        if !product.is_empty() {
            attest_ids.set_product(product);
        }
        if !serial.is_empty() {
            attest_ids.set_serial(serial);
        }
        if !imei.is_empty() {
            attest_ids.set_imei(imei);
        }
        if !meid.is_empty() {
            attest_ids.set_meid(meid);
        }
        if !manufacturer.is_empty() {
            attest_ids.set_manufacturer(manufacturer);
        }
        if !model.is_empty() {
            attest_ids.set_model(model);
        }
        if !imei2.is_empty() {
            attest_ids.set_second_imei(imei2);
        }
        attest_ids
    }
}

impl From<legacy::SetAttestationIdsRequest> for AttestationIdsWrapper {
    fn from(req: legacy::SetAttestationIdsRequest) -> Self {
        wire::AttestationIdInfo {
            brand: req.brand.clone(),
            device: req.device.clone(),
            product: req.product.clone(),
            serial: req.serial.clone(),
            imei: req.imei.clone(),
            // `imei2` is explicitly set to empty, as this legacy format
            // did not support it.
            imei2: Vec::new(),
            meid: req.meid.clone(),
            manufacturer: req.manufacturer.clone(),
            model: req.model.clone(),
        }
        .into()
    }
}

impl From<legacy::SetAttestationIdsKM3Request> for AttestationIdsWrapper {
    fn from(req: legacy::SetAttestationIdsKM3Request) -> Self {
        let mut wrapper: Self = req.base.clone().into();
        wrapper.wire_info.imei2 = req.second_imei.clone();
        wrapper
    }
}
