# Copyright (C) 2025 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

LOCAL_DIR := $(GET_LOCAL_DIR)

MODULE := $(LOCAL_DIR)

MODULE_SRCS += \
	$(LOCAL_DIR)/lib.rs \

MODULE_RUST_EDITION := 2021
MODULE_CRATE_NAME := desktop_keymint

# Path to the file produced by the faceauth_authority_apk_hashes_rs genrule (passed via build variable)
FACEAUTH_HASH_TARGET := $(call TOBUILDDIR,$(LOCAL_DIR))/faceauth_authority_apk_hashes.rs

ifeq ($(FACEAUTH_AUTHORITY_APK_HASHES_RS),)
$(info FACEAUTH_AUTHORITY_APK_HASHES_RS is empty, using placeholder for faceauth_authority_apk_hashes.rs)
$(FACEAUTH_HASH_TARGET):
	@mkdir -p $(dir $@)
	@echo 'pub const EXPECTED_AUTHORITY_HASH: [u8; 64] = [0; 64];' > $@
else
# Copy the file provided by Soong
$(FACEAUTH_HASH_TARGET): $(FACEAUTH_AUTHORITY_APK_HASHES_RS)
	@mkdir -p $(dir $@)
	@cp $< $@
endif

# Define dependencies and set the environment for the include! macro
MODULE_SRCDEPS += $(FACEAUTH_HASH_TARGET)
MODULE_RUST_ENV += OUT_DIR=$(call TOBUILDDIR,$(LOCAL_DIR))

ifeq (true,$(call TOBOOL,$(AVF_ENABLE_ADVANCE_MULTITENANCY)))
	MODULE_RUSTFLAGS += --cfg "advance_multitenancy"
endif

MODULE_LIBRARY_DEPS += \
	$(DESKTOP_TRUSTY_BUILD_PARAMS_RS) \
	$(call FIND_CRATE,log) \
	frameworks/native/libs/binder/trusty/rust \
	frameworks/native/libs/binder/trusty/rust/rpcbinder \
	trusty/user/base/lib/bssl-crypto-rust \
	trusty/user/base/lib/hwbcc/rust \
	trusty/user/base/lib/keymint-rust/common \
	trusty/user/base/lib/keymint-rust/ta \
	trusty/user/base/lib/keymint-rust/wire \
	trusty/user/base/lib/rpcbinder_rs \
	trusty/user/base/lib/service_manager/client \
	trusty/user/base/lib/trusty-std \
	trusty/user/desktop/interface/boot_params/aidl \
	hardware/interfaces/security/authgraph/aidl \
	trusty/user/base/lib/authgraph-rust/boringssl \
	$(call FIND_CRATE,coset) \
	trusty/user/desktop/lib/boot_info \

MODULE_RUST_USE_CLIPPY := true

include make/library.mk
