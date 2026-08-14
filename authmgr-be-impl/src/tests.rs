// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

//! Unit tests for the AuthMgr BE core functionality using different trait implementations.
use crate::mock_storage::MockPersistentStorage;
use crate::AuthMgrBeDevice;
use authgraph_core::key::{CertChain, DiceChainEntry, InstanceIdentifier, Policy};
use authgraph_core_test::{
    create_dice_cert_chain_for_guest_os, create_dice_leaf_cert, SAMPLE_INSTANCE_HASH,
    TEST_OS_COMPONENT_NAME,
};
use authmgr_be::authorization::AuthMgrBE;
use authmgr_be::data_structures::MemoryLimits;
use authmgr_be::error::{Error, ErrorCode};
use authmgr_be_test::{test_auth_mgr_protocol_succeeds_single_pvm, Client, RpcConnectionInfo, PVM};
use authmgr_common::signed_connection_request::AUTHMGR_BE_TRANSPORT_ID;
use authmgr_common_util::{
    get_constraint_spec_for_static_trusty_ta, get_constraints_spec_for_trusty_vm,
    policy_for_dice_node,
};
use coset::CborSerializable;
use dice_policy::NodeConstraints;
use std::collections::HashMap;
use std::sync::Arc;

use authmgr_be::data_structures::{
    PersistentInstanceContext, StorageModeForPvm, VERSION_PERSISTENT_INSTANCE_CONTEXT,
};
use authmgr_be::traits::{Device, PersistentStorage, RawConnection, Storage, WriteMode};
use authmgr_common::DicePolicy;

const HWCRYPTO_SERVICE_NAME: &str = "hwcrypto";
const SECURE_STORAGE_SERVICE_NAME: &str = "secure_storage";

#[test]
fn test_auth_mgr_protocol_single_pvm() {
    // Create a single persistent pvm with two clients, with the corresponding entries in the
    // AuthMgrBeDevice
    let (sign_key, cdi_values, dice_cert) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        1,
        true, /*normal mode*/
    );
    let cert_chain = CertChain::from_slice(&dice_cert).expect("error in decoding the dice cert");
    let pvm_instance_id = cert_chain
        .extract_instance_identifier_in_guest_os_entry()
        .expect("error in extracting instance id")
        .unwrap();
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);

    let dice_policy = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert, constraint_spec)
            .expect("failed to build DICE policy for pvm")
            .to_vec()
            .expect("failed to encode DICE policy for pvm"),
    );

    let transport_id = u16::from_le_bytes([0x08, 0x04]);
    let crypto_traits = crate::crypto_trait_impls();
    let mut pvm = PVM::new(
        cert_chain,
        dice_policy.clone(),
        sign_key,
        crypto_traits.ecdsa,
        crypto_traits.rng,
        transport_id,
    );

    let leaf_cert_bytes_km = create_dice_leaf_cert(&cdi_values, "keymint", 1);
    let dice_leaf_km =
        DiceChainEntry::from_slice(&leaf_cert_bytes_km).expect("error in decoding leaf cert");
    let client_constraint_spec_km = get_constraint_spec_for_static_trusty_ta();
    let dice_leaf_policy_km = Policy(
        policy_for_dice_node(&dice_leaf_km, client_constraint_spec_km)
            .expect("failed to create dice policy for keymint")
            .to_vec()
            .expect("failed to encode policy for keymint TA"),
    );
    let km_ta = Client::new(
        dice_leaf_km,
        dice_leaf_policy_km,
        vec![HWCRYPTO_SERVICE_NAME.to_string(), SECURE_STORAGE_SERVICE_NAME.to_string()],
        crate::crypto_trait_impls().rng,
    );
    pvm.add_client(km_ta);

    let leaf_cert_bytes_wv = create_dice_leaf_cert(&cdi_values, "widevine", 1);
    let dice_leaf_wv =
        DiceChainEntry::from_slice(&leaf_cert_bytes_wv).expect("error in decoding leaf cert");
    let client_constraint_spec_wv = get_constraint_spec_for_static_trusty_ta();
    let dice_leaf_policy_wv = Policy(
        policy_for_dice_node(&dice_leaf_wv, client_constraint_spec_wv)
            .expect("failed to create dice policy for widevine")
            .to_vec()
            .expect("failed to encode policy for widevine TA"),
    );
    let wv_ta = Client::new(
        dice_leaf_wv,
        dice_leaf_policy_wv,
        vec![HWCRYPTO_SERVICE_NAME.to_string(), SECURE_STORAGE_SERVICE_NAME.to_string()],
        crate::crypto_trait_impls().rng,
    );
    pvm.add_client(wv_ta);

    let mut allowed_persistent_instances = HashMap::<InstanceIdentifier, Policy>::new();
    allowed_persistent_instances.insert(pvm_instance_id, dice_policy);

    let device = AuthMgrBeDevice::new(AUTHMGR_BE_TRANSPORT_ID, allowed_persistent_instances);

    let mut authmgr_be = AuthMgrBE::new(
        crate::crypto_trait_impls(),
        Box::new(device),
        Box::new(MockPersistentStorage::new()),
        MemoryLimits::default(),
    )
    .expect("error in creating AuthMgrBE.");

    test_auth_mgr_protocol_succeeds_single_pvm(&mut authmgr_be, pvm);
}

/// Tests that attempting a NotNormal recovery with a DICE certificate chain signed by a
/// different root key (e.g., simulating an unauthorized or mismatched recovery image) is
/// rejected by root constraint verification with `CryptographicVerificationFailed`.
#[test]
fn test_not_normal_recovery_with_mismatched_root_key_fails() {
    // 1. Setup Normal PVM with root CDI = 1
    let (sign_key, _, dice_cert) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        1,
        true, /* normal mode */
    );
    let cert_chain = CertChain::from_slice(&dice_cert).expect("decode dice cert");
    let secondary_uuid: [u8; 16] = [
        0xdf, 0x26, 0x1d, 0x53, 0x37, 0x89, 0x42, 0x4b, 0x8f, 0xeb, 0x7b, 0x80, 0xab, 0xae, 0x00,
        0x9c,
    ];
    let pvm_instance_id =
        authmgr_be::data_structures::InstanceIdentifier::new_for_test_vm(secondary_uuid);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let dice_policy = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert, constraint_spec.clone())
            .expect("build DICE policy")
            .to_vec()
            .expect("encode DICE policy"),
    );

    let transport_id = u16::from_le_bytes([0x08, 0x04]);
    let crypto_traits = crate::crypto_trait_impls();
    let mut normal_pvm = PVM::new(
        cert_chain,
        dice_policy.clone(),
        sign_key,
        crypto_traits.ecdsa,
        crypto_traits.rng,
        transport_id,
    );

    let mut allowed_persistent_instances = HashMap::<InstanceIdentifier, Policy>::new();
    allowed_persistent_instances.insert(pvm_instance_id.0.to_vec(), dice_policy);
    let device = AuthMgrBeDevice::new(AUTHMGR_BE_TRANSPORT_ID, allowed_persistent_instances);

    let mut authmgr_be = AuthMgrBE::new(
        crate::crypto_trait_impls(),
        Box::new(device),
        Box::new(MockPersistentStorage::new()),
        MemoryLimits::default(),
    )
    .expect("create AuthMgrBE");

    // 2. Complete authentication for the Normal instance so its policy is saved to storage
    let challenge = authmgr_be
        .init_authentication(
            &mut normal_pvm.rpc_connection,
            &normal_pvm.dice_chain.clone().to_vec().unwrap(),
            Some(&pvm_instance_id.0),
        )
        .expect("init_authentication failed");
    let signature = normal_pvm.sign_connection_request(challenge).unwrap();
    authmgr_be
        .complete_authentication(
            &mut normal_pvm.rpc_connection,
            &signature,
            &normal_pvm.dice_chain_policy.0,
        )
        .expect("complete_authentication for Normal PVM failed");
    authmgr_be
        .clear_cache_upon_main_connection_close(&mut normal_pvm.rpc_connection)
        .expect("clear cache on connection close");

    // 3. Create a NotNormal recovery PVM with the same instance hash, but DIFFERENT root CDI = 2
    let (sign_key_recovery, _, dice_cert_recovery) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        2,     /* mismatched root key */
        false, /* NotNormal / recovery mode */
    );
    let cert_chain_recovery = CertChain::from_slice(&dice_cert_recovery).unwrap();
    let dice_policy_recovery = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert_recovery, constraint_spec)
            .unwrap()
            .to_vec()
            .unwrap(),
    );
    let recovery_transport_id = u16::from_le_bytes([0x08, 0x05]);
    let recovery_crypto_traits = crate::crypto_trait_impls();
    let mut recovery_pvm = PVM::new(
        cert_chain_recovery,
        dice_policy_recovery,
        sign_key_recovery,
        recovery_crypto_traits.ecdsa,
        recovery_crypto_traits.rng,
        recovery_transport_id,
    );

    // 4. Attempt recovery authentication and assert that it fails with
    // CryptographicVerificationFailed
    let recovery_challenge = authmgr_be
        .init_authentication(
            &mut recovery_pvm.rpc_connection,
            &recovery_pvm.dice_chain.clone().to_vec().unwrap(),
            Some(&pvm_instance_id.0),
        )
        .expect("init_authentication for recovery PVM failed");
    let recovery_signature = recovery_pvm.sign_connection_request(recovery_challenge).unwrap();

    let result = authmgr_be.complete_authentication(
        &mut recovery_pvm.rpc_connection,
        &recovery_signature,
        &recovery_pvm.dice_chain_policy.0,
    );

    assert!(result.is_err(), "NotNormal recovery with mismatched root key should be rejected");
    assert_eq!(
        result.unwrap_err().0,
        ErrorCode::CryptographicVerificationFailed,
        "Expected CryptographicVerificationFailed error"
    );
}

/// Tests that presenting an empty DICE certificate chain (`dice_cert_chain = Some(vec![])`)
/// during NotNormal recovery fails policy matching with `DicePolicyMatchingFailed`.
#[test]
fn test_not_normal_recovery_empty_dice_chain_fails() {
    // 1. Setup Normal PVM with root CDI = 1
    let (sign_key, _, dice_cert) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        1,
        true, /* normal mode */
    );
    let cert_chain = CertChain::from_slice(&dice_cert).expect("decode dice cert");
    let secondary_uuid: [u8; 16] = [
        0xdf, 0x26, 0x1d, 0x53, 0x37, 0x89, 0x42, 0x4b, 0x8f, 0xeb, 0x7b, 0x80, 0xab, 0xae, 0x00,
        0x9c,
    ];
    let pvm_instance_id =
        authmgr_be::data_structures::InstanceIdentifier::new_for_test_vm(secondary_uuid);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let dice_policy = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert, constraint_spec.clone())
            .expect("build DICE policy")
            .to_vec()
            .expect("encode DICE policy"),
    );

    let transport_id = u16::from_le_bytes([0x08, 0x04]);
    let crypto_traits = crate::crypto_trait_impls();
    let mut normal_pvm = PVM::new(
        cert_chain,
        dice_policy.clone(),
        sign_key,
        crypto_traits.ecdsa,
        crypto_traits.rng,
        transport_id,
    );

    let mut allowed_persistent_instances = HashMap::<InstanceIdentifier, Policy>::new();
    allowed_persistent_instances.insert(pvm_instance_id.0.to_vec(), dice_policy);
    let device = AuthMgrBeDevice::new(AUTHMGR_BE_TRANSPORT_ID, allowed_persistent_instances);

    let mut authmgr_be = AuthMgrBE::new(
        crate::crypto_trait_impls(),
        Box::new(device),
        Box::new(MockPersistentStorage::new()),
        MemoryLimits::default(),
    )
    .expect("create AuthMgrBE");

    // 2. Complete authentication for Normal instance
    let challenge = authmgr_be
        .init_authentication(
            &mut normal_pvm.rpc_connection,
            &normal_pvm.dice_chain.clone().to_vec().unwrap(),
            Some(&pvm_instance_id.0),
        )
        .expect("init_authentication failed");
    let signature = normal_pvm.sign_connection_request(challenge).unwrap();
    authmgr_be
        .complete_authentication(
            &mut normal_pvm.rpc_connection,
            &signature,
            &normal_pvm.dice_chain_policy.0,
        )
        .expect("complete_authentication for Normal PVM failed");
    authmgr_be
        .clear_cache_upon_main_connection_close(&mut normal_pvm.rpc_connection)
        .expect("clear cache on connection close");

    // 3. Create a NotNormal recovery PVM with an empty DICE cert chain
    let (sign_key_recovery, _, dice_cert_recovery) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        1,
        false, /* NotNormal / recovery mode */
    );
    let cert_chain_recovery = CertChain::from_slice(&dice_cert_recovery).unwrap();
    let recovery_crypto_traits = crate::crypto_trait_impls();
    let leaf_pub_key = cert_chain_recovery.validate(&*recovery_crypto_traits.ecdsa).unwrap();
    // CBOR encoding for `[1, []]` (version 1 DICE policy with empty node constraints)
    let empty_dice_policy_cbor = vec![0x82, 0x01, 0x80];
    let dice_policy_recovery = Policy(empty_dice_policy_cbor);
    let empty_cert_chain = CertChain {
        version: cert_chain_recovery.version,
        root_key: leaf_pub_key,
        dice_cert_chain: Some(vec![]),
    };
    let recovery_transport_id = u16::from_le_bytes([0x08, 0x05]);
    let mut recovery_pvm = PVM::new(
        empty_cert_chain.clone(),
        dice_policy_recovery,
        sign_key_recovery,
        recovery_crypto_traits.ecdsa,
        recovery_crypto_traits.rng,
        recovery_transport_id,
    );

    // 4. Attempt recovery authentication; complete fails because empty
    // cert chain fails policy matching
    let recovery_challenge = authmgr_be
        .init_authentication(
            &mut recovery_pvm.rpc_connection,
            &empty_cert_chain.to_vec().unwrap(),
            Some(&pvm_instance_id.0),
        )
        .expect("init_authentication for recovery PVM failed");
    let recovery_signature = recovery_pvm.sign_connection_request(recovery_challenge).unwrap();

    let result = authmgr_be.complete_authentication(
        &mut recovery_pvm.rpc_connection,
        &recovery_signature,
        &recovery_pvm.dice_chain_policy.0,
    );

    assert!(result.is_err(), "NotNormal recovery with empty DICE cert chain must fail");
    assert_eq!(
        result.unwrap_err().0,
        ErrorCode::DicePolicyMatchingFailed,
        "Expected DicePolicyMatchingFailed error"
    );
}

/// Tests that passing an empty CBOR byte slice as a DICE certificate chain to
/// `init_authentication()` fails immediately with `InvalidDiceCertChain`.
#[test]
fn test_init_authentication_empty_dice_chain_fails() {
    let allowed_persistent_instances = HashMap::<InstanceIdentifier, Policy>::new();
    let device = AuthMgrBeDevice::new(AUTHMGR_BE_TRANSPORT_ID, allowed_persistent_instances);

    let mut authmgr_be = AuthMgrBE::new(
        crate::crypto_trait_impls(),
        Box::new(device),
        Box::new(MockPersistentStorage::new()),
        MemoryLimits::default(),
    )
    .expect("create AuthMgrBE");

    let transport_id = u16::from_le_bytes([0x08, 0x04]);
    let mut rpc_conn = RpcConnectionInfo::new(transport_id);
    let result = authmgr_be.init_authentication(&mut rpc_conn, &[], None);

    assert!(result.is_err(), "Empty DICE chain must fail authorization");
    assert_eq!(
        result.unwrap_err().0,
        ErrorCode::InvalidDiceCertChain,
        "Expected InvalidDiceCertChain error"
    );
}

struct PostFactoryTestDevice;

impl Device for PostFactoryTestDevice {
    fn get_self_transport_id(
        &self,
    ) -> Result<authmgr_common::signed_connection_request::TransportID, Error> {
        Ok(AUTHMGR_BE_TRANSPORT_ID)
    }
    fn handover_client_connection(
        &self,
        _service_name: &str,
        _seq_num: i64,
        _conn: Box<dyn RawConnection>,
        _is_persistent: bool,
    ) -> Result<(), Error> {
        Ok(())
    }
    fn is_factory_provisioning_allowed(&self) -> Result<bool, Error> {
        Ok(false) // Simulated post-factory device
    }
    fn do_maintenance_during_boot(
        &mut self,
        _storage: &mut dyn PersistentStorage,
    ) -> Result<(), Error> {
        // Protect pre-seeded test VM context on boot
        // (prevents deletion of IDs returning true for is_test())
        Ok(())
    }
}

#[derive(Clone, Default)]
struct SharedMockStorage(std::sync::Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>);

impl authmgr_be::traits::Storage for SharedMockStorage {
    fn read(&self, file_path: &str) -> Result<Option<Vec<u8>>, Error> {
        let map = self.0.lock().unwrap();
        Ok(map.get(file_path).cloned())
    }

    fn write(
        &mut self,
        file_path: &str,
        data: &[u8],
        write_mode: authmgr_be::traits::WriteMode,
    ) -> Result<(), Error> {
        let mut map = self.0.lock().unwrap();
        match write_mode {
            authmgr_be::traits::WriteMode::CreateExclusive => {
                if map.contains_key(file_path) {
                    return Err(authmgr_be::am_err!(InternalError, "already exists"));
                }
                map.insert(file_path.to_string(), authmgr_be::try_to_vec(data)?);
                Ok(())
            }
            authmgr_be::traits::WriteMode::OverwriteExisting => {
                if let std::collections::hash_map::Entry::Occupied(mut e) =
                    map.entry(file_path.to_string())
                {
                    e.insert(authmgr_be::try_to_vec(data)?);
                    Ok(())
                } else {
                    Err(authmgr_be::am_err!(InternalError, "not found"))
                }
            }
        }
    }

    fn list_file_names(&self) -> Result<Vec<String>, Error> {
        let map = self.0.lock().unwrap();
        Ok(map.keys().cloned().collect())
    }

    fn delete_file(&mut self, file_path: &str) -> Result<(), Error> {
        let mut map = self.0.lock().unwrap();
        map.remove(file_path).ok_or(authmgr_be::am_err!(InternalError, "not found"))?;
        Ok(())
    }
}

impl authmgr_be::traits::PersistentStorage for SharedMockStorage {}

#[test]
fn test_notnormal_chain_skips_factory_gate() {
    // Target the explicit Security VM Instance Identifier (MSB 0x80 set).
    // Using new_for_test_vm conveniently sets the persistent flag while making
    // the ID recognizable for the test's maintenance override.
    let victim_id = authmgr_be::data_structures::InstanceIdentifier::new_for_test_vm([
        0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ]);

    // Build Security VM's legitimate Normal policy (Key #1) and pre-seed MockStorage
    let (_, _, dice_cert_normal) =
        create_dice_cert_chain_for_guest_os(Some(SAMPLE_INSTANCE_HASH), 1, true /* Normal */);
    let constraint_spec_normal = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let dice_policy_normal = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert_normal, constraint_spec_normal)
            .expect("failed to build DICE policy")
            .to_vec()
            .expect("failed to encode DICE policy"),
    );

    let mut mock_storage = MockPersistentStorage::new();
    let normal_path = mock_storage
        .build_storage_file_path_for_instance(&victim_id, &StorageModeForPvm::Normal)
        .expect("failed to build storage file path");
    let normal_ctx = PersistentInstanceContext {
        version: VERSION_PERSISTENT_INSTANCE_CONTEXT,
        sequence_number: 1,
        dice_policy: Arc::new(DicePolicy::from_slice(&dice_policy_normal.0).unwrap()),
    };
    mock_storage
        .write(
            &normal_path,
            &normal_ctx.to_bytes().expect("failed to serialize context"),
            WriteMode::CreateExclusive,
        )
        .expect("failed to seed storage with SECURITY_VM_INSTANCE_ID");

    let mut authmgr_be = AuthMgrBE::new(
        crate::crypto_trait_impls(),
        Box::new(PostFactoryTestDevice),
        Box::new(mock_storage),
        MemoryLimits::default(),
    )
    .expect("error in creating AuthMgrBE.");

    // Construct forged self-signed NotNormal chain targeting victim_id with key #2
    let (sign_key_forged, _, dice_cert_forged) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        2,     /* different root key / CDI */
        false, /* mode = NotNormal */
    );
    let cert_chain_forged =
        CertChain::from_slice(&dice_cert_forged).expect("error in decoding the dice cert");
    let constraint_spec_forged = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let dice_policy_forged = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert_forged, constraint_spec_forged)
            .expect("failed to build DICE policy")
            .to_vec()
            .expect("failed to encode DICE policy"),
    );

    let mut pvm_forged = PVM::new(
        cert_chain_forged,
        dice_policy_forged,
        sign_key_forged,
        crate::crypto_trait_impls().ecdsa,
        crate::crypto_trait_impls().rng,
        u16::from_le_bytes([0x08, 0x04]),
    );

    // Attempt authentication post-factory targeting victim_id with NotNormal forged chain
    let challenge = authmgr_be
        .init_authentication(&mut pvm_forged.rpc_connection, &dice_cert_forged, Some(&victim_id.0))
        .expect("init_auth failed");
    let signature =
        pvm_forged.sign_connection_request(challenge).expect("signing connection request failed");

    let result = authmgr_be.complete_authentication(
        &mut pvm_forged.rpc_connection,
        &signature,
        &pvm_forged.dice_chain_policy.0,
    );

    // Verify that complete_authentication with a NotNormal forged chain is rejected on
    // a post-factory device with CryptographicVerificationFailed
    assert!(
        matches!(result, Err(Error(ErrorCode::CryptographicVerificationFailed, _))),
        "Expected complete_authentication to fail with CryptographicVerificationFailed, got: {:?}",
        result
    );
}

#[test]
fn test_degenerate_dice_policy_does_not_overwrite_stored_policy() {
    use authmgr_be::traits::Storage;

    // 1. Create a persistent pVM with valid DICE cert chain and valid policy.
    let (sign_key, _cdi_values, dice_cert) = create_dice_cert_chain_for_guest_os(
        Some(SAMPLE_INSTANCE_HASH),
        1,
        true, /*normal mode*/
    );
    let cert_chain = CertChain::from_slice(&dice_cert).expect("error in decoding the dice cert");
    let _pvm_instance_id = cert_chain
        .extract_instance_identifier_in_guest_os_entry()
        .expect("error in extracting instance id")
        .unwrap();
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);

    let valid_dice_policy = Policy(
        dice_policy_builder::policy_for_dice_chain(&dice_cert, constraint_spec)
            .expect("failed to build DICE policy for pvm")
            .to_vec()
            .expect("failed to encode DICE policy for pvm"),
    );

    let transport_id = u16::from_le_bytes([0x08, 0x04]);
    let crypto_traits = crate::crypto_trait_impls();
    let mut pvm = PVM::new(
        cert_chain.clone(),
        valid_dice_policy.clone(),
        sign_key,
        crypto_traits.ecdsa,
        crypto_traits.rng,
        transport_id,
    );

    let secondary_uuid: [u8; 16] = [
        0xdf, 0x26, 0x1d, 0x53, 0x37, 0x89, 0x42, 0x4b, 0x8f, 0xeb, 0x7b, 0x80, 0xab, 0xae, 0x00,
        0x9c,
    ];
    let instance_id =
        authmgr_be::data_structures::InstanceIdentifier::new_for_test_vm(secondary_uuid);

    // Register instance policy in device allowed_persistent_instances
    let mut allowed_persistent_instances = HashMap::<InstanceIdentifier, Policy>::new();
    allowed_persistent_instances.insert(instance_id.0.to_vec(), valid_dice_policy.clone());

    let device = AuthMgrBeDevice::new(AUTHMGR_BE_TRANSPORT_ID, allowed_persistent_instances);
    let shared_storage = SharedMockStorage::default();

    let mut authmgr_be = AuthMgrBE::new(
        crate::crypto_trait_impls(),
        Box::new(device),
        Box::new(shared_storage.clone()),
        MemoryLimits::default(),
    )
    .expect("error in creating AuthMgrBE.");

    // Initial authentication run storing valid_dice_policy in persistent storage.
    let challenge = authmgr_be
        .init_authentication(
            &mut pvm.rpc_connection,
            &pvm.dice_chain.clone().to_vec().expect("error in encoding the DICE chain"),
            Some(&instance_id.0),
        )
        .expect("init_auth 1 failed");
    let signature =
        pvm.sign_connection_request(challenge).expect("signing connection request failed");

    authmgr_be
        .complete_authentication(&mut pvm.rpc_connection, &signature, &valid_dice_policy.0)
        .expect("complete_auth 1 failed");

    // Close main connection to clear cache
    authmgr_be
        .clear_cache_upon_main_connection_close(&mut pvm.rpc_connection)
        .expect("clear cache failed");

    // Construct a degenerate DICE policy consisting of N empty NodeConstraints arrays
    // Plus 2 accounts for the version and root public key header nodes in
    // ExplicitKeyDiceCertChain CBOR array.
    let cert_chain_len = cert_chain.dice_cert_chain.as_ref().map_or(0, |v| v.len()) + 2;
    let degenerate_dice_policy = authmgr_common::DicePolicy {
        version: authmgr_common::DICE_POLICY_VERSION,
        node_constraints_list: vec![NodeConstraints(vec![].into_boxed_slice()); cert_chain_len]
            .into_boxed_slice(),
    };
    let degenerate_policy_bytes =
        degenerate_dice_policy.clone().to_vec().expect("failed to encode degenerate dice policy");

    // Re-authenticate pVM, sending degenerate_policy_bytes over RPC
    let challenge2 = authmgr_be
        .init_authentication(
            &mut pvm.rpc_connection,
            &pvm.dice_chain.clone().to_vec().expect("error in encoding the DICE chain"),
            Some(&instance_id.0),
        )
        .expect("init_auth 2 failed");
    let signature2 =
        pvm.sign_connection_request(challenge2).expect("signing connection request 2 failed");

    let res = authmgr_be.complete_authentication(
        &mut pvm.rpc_connection,
        &signature2,
        &degenerate_policy_bytes,
    );
    assert!(
        matches!(res, Err(Error(ErrorCode::InvalidDicePolicy, _))),
        "complete_auth 2 should fail with InvalidDicePolicy due to \
         non-monotonic policy update, got: {:?}",
        res
    );

    // Read stored policy from persistent storage and verify it was not overwritten with
    // degenerate policy
    let storage_file_path = shared_storage
        .build_storage_file_path_for_instance(
            &instance_id,
            &authmgr_be::data_structures::StorageModeForPvm::Normal,
        )
        .expect("failed to build storage file path");

    let stored_bytes = shared_storage
        .read(&storage_file_path)
        .expect("failed to read storage")
        .expect("stored instance context file not found");

    let stored_context =
        authmgr_be::data_structures::PersistentInstanceContext::from_bytes(&stored_bytes)
            .expect("failed to deserialize stored instance context");

    let expected_valid_policy = authmgr_common::DicePolicy::from_slice(&valid_dice_policy.0)
        .expect("failed to decode valid policy");

    assert_eq!(*stored_context.dice_policy, expected_valid_policy);
    assert_ne!(*stored_context.dice_policy, degenerate_dice_policy);
}
