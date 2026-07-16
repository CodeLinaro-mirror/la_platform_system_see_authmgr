// Copyright 2025 Google LLC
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

//! Traits representing crypto abstractions and device specific functionality
use crate::am_err;
use crate::data_structures::{
    hex_encode_into, ClientId, ConnectionAuthState, ContextFileNameMetaData, InstanceIdentifier,
    StorageModeForPvm, INSTANCE_IDENTIFIER_SIZE, UUID_SIZE,
};
use crate::error::{Error, ErrorCode};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use authgraph_core::key::CertChain;
use authmgr_common::{signed_connection_request::TransportID, DicePolicy};
use core::fmt::Write;

const INSTANCE_ID_HEX_ENCODED_SIZE: usize = INSTANCE_IDENTIFIER_SIZE * 2;
const STORAGE_MODE_HEX_ENCODED_SIZE: usize = 2;

/// Trait defining device specific functionality
pub trait Device: Send {
    /// Return the transport ID of the AuthMgr BE
    fn get_self_transport_id(&self) -> Result<TransportID, Error>;

    /// Connect to the trusted service identified by `service_name` and hand over the client
    /// connection along with the client's unique sequence number.
    /// The client connection is an object of the trait implementation: `RawConnection`. At the end
    /// of this method, the vendor implementation must close the handle to the file descriptor
    /// underlying this connection such that:
    /// 1) if the `handover_client_connection` is successful, the underlying file description
    ///    should be kept open for the client and the trusted service to be able to communicate.
    /// 2) if the `handover_client_connection` failed, then this is the last handle to the file
    ///    description underlying this connection from the AuthMgr BE side, and therefore, closing
    ///    the handle to it should close the underlying file description.
    fn handover_client_connection(
        &self,
        service_name: &str,
        client_seq_number: i64,
        client_conn_handle: Box<dyn RawConnection>,
        is_persistent: bool,
    ) -> Result<(), Error>;

    /// Check whether the persistent instance with the given instance id and the dice cert chain is
    /// allowed to be created.
    fn is_persistent_instance_creation_allowed(
        &self,
        _instance_id: &InstanceIdentifier,
        _dice_chain: &CertChain,
    ) -> Result<bool, Error> {
        // The default implementation allows creation of persistent vms if TEE is in the factory
        // provisioning stage.
        self.is_factory_provisioning_allowed()
    }

    /// Return true if TEE  is in the factory provisioning stage.
    /// This information is useful to make two decisions in authmgr protocol:
    /// 1. whether to allow creation of persistent vms (persistent vms are allowed to be created by
    ///    default if the TEE is in the factory provisioning stage)
    /// 2. whether to skip deletion of certain test-vms that needs to survive reboot, at the boot
    ///    time of authmgr-be (all test-vms are deleted by default during reboot if the TEE is not
    ///    in the factory provisioning stage)
    fn is_factory_provisioning_allowed(&self) -> Result<bool, Error>;

    /// Check whether the root key in the given DICE chain matches the device UDS public key or is authorized.
    ///
    /// Returns `Ok(false)` by default so unauthorized root keys are securely denied unless explicitly
    /// overridden by a device implementation.
    fn verify_root_key_authorized(&self, _dice_chain: &CertChain) -> Result<bool, Error> {
        Ok(false)
    }

    /// This is an extension point to allow any maintenance tasks to be performed during (re-)boot
    /// of the AuthMgr-BE. An example is deletion of the persistent test-vms, which the default
    /// implementation does.
    fn do_maintenance_during_boot(
        &mut self,
        persistent_storage: &mut dyn PersistentStorage,
    ) -> Result<(), Error> {
        let file_names = persistent_storage.list_file_names()?;
        for file_name in file_names {
            // Only the files storing test-vm contexts are relevant here.
            if file_name == persistent_storage.get_global_seq_num_storage_path() {
                continue;
            }
            let instance_id =
                persistent_storage.extract_metadata_from_context_file_name(&file_name)?.instance_id;
            if instance_id.is_test() {
                if !self.is_factory_provisioning_allowed()? {
                    // delete if the TEE is not in factory provisioning stage
                    persistent_storage.delete_file(&file_name)?;
                } else {
                    // check if the given test-vm should survive reboot
                    if !self.test_vm_survives_reboot(&instance_id) {
                        persistent_storage.delete_file(&file_name)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// This is an extension point for cleaning up an instance.
    /// The default implementation deletes the client contexts belonging to the given instance and
    /// the instance contexts. Before deleting the client contexts, an extension point for cleaning
    /// up any resources used by clients is called.
    fn clean_up_instance(
        &mut self,
        persistent_storage: &mut dyn PersistentStorage,
        instance_id: &InstanceIdentifier,
        storage_mode: StorageModeForPvm,
    ) -> Result<(), Error> {
        let file_names = persistent_storage.list_file_names()?;
        for file_name in file_names {
            // Only the files storing instance or client contexts are relevant here.
            if file_name == persistent_storage.get_global_seq_num_storage_path() {
                continue;
            }
            let context_metadata =
                persistent_storage.extract_metadata_from_context_file_name(&file_name)?;
            let client_context_prefix = persistent_storage.get_client_context_storage_prefix();
            let instance_context_prefix = persistent_storage.get_instance_context_storage_prefix();
            if context_metadata.instance_id == *instance_id
                && context_metadata.storage_mode == storage_mode
            {
                if context_metadata.context_prefix == client_context_prefix {
                    self.clean_up_client(persistent_storage, file_name)?;
                } else if context_metadata.context_prefix == instance_context_prefix {
                    persistent_storage.delete_file(&file_name)?;
                }
            }
        }
        Ok(())
    }

    /// This is an extension point for cleaning up a client, given the storage path for the client
    /// context.
    /// The default implementation simply deletes the client context file. As per b/477555715, in
    /// the future, we will add the logic that informs the trusted services that the client has
    /// connected to, and those which need to be informed upon client deletion,
    /// to free up resources.
    fn clean_up_client(
        &mut self,
        persistent_storage: &mut dyn PersistentStorage,
        client_context_file_path: String,
    ) -> Result<(), Error> {
        persistent_storage.delete_file(&client_context_file_path)
    }

    /// This is a helper method to check whether a given instance id belongs to a test-vm that needs
    /// to survive reboot of AuthMgrBE. By default all test-vms are deleted during the reboot of
    /// AuthMgrBE. This is an extension point to add an exception to that rule, so that certain
    /// test-vms which are known to the AuthMgrBE TA implementation can survive a reboot for testing
    /// purposes.
    /// Note that the exceptions added through this extension point are honored only if the TEE is
    /// in factory provisioning stage. All test-vms, regardless of any exceptions added through this
    /// extension point will be deleted when the TEE moves from factory provisioning stage to
    /// production stage.
    /// The default implementation returns false.
    fn test_vm_survives_reboot(&self, _instance_id: &InstanceIdentifier) -> bool {
        false
    }

    /// Allows OEMs to override the stored policy of a pVM instance.
    ///
    /// This method is called during the instance authentication flow, after fetching the
    /// currently stored `DicePolicy` for a given `InstanceIdentifier` but before comparing it
    /// against the latest policy derived from the instance's presented DICE certificate chain.
    ///
    /// # WARNING
    /// Modifying the stored policy incorrectly can lead to severe security regressions, potentially
    /// allowing unauthorized instances to be authenticated. This method should ONLY be used
    /// in very specific scenarios, such as recovering from a compromise where a policy update
    /// is absolutely necessary.
    ///
    /// # Motivating Example: Key Rotation
    /// One scenario where overriding the policy is necessary is during key rotation. The DICE
    /// policy can include an “authority hash” with an “exact match” constraint. The authority hash
    /// is a hash of the public key used to verify the authenticity of a software image. If the
    /// signing key is compromised, it must be rotated. This rotation changes the authority hash in
    /// new DICE certificates. Without this extension point, the new DICE chain would fail to match
    /// the previously stored policy (which contains the old authority hash), preventing the
    /// instance from booting. This method allows OEMs to provide an updated `DicePolicy` to be used
    /// for the current authentication attempt, effectively overriding the stored policy for
    /// this instance.
    fn override_stored_policy_for_instance(
        &self,
        _instance_id: &InstanceIdentifier,
        _stored_policy: &DicePolicy,
    ) -> Option<DicePolicy> {
        // Return None in the default implementation.
        None
    }

    /// The goal of this method is the same as that of the `overwite_stored_policy_for_instance`
    /// method, but this focuses on the DICE policy of a client in the pvm instance.
    ///
    /// This method is called during the client authorization flow, after fetching the
    /// currently stored `DicePolicy` for a given `InstanceIdentifier` and a `ClientId` but before
    /// comparing it against the latest policy derived from the client's presented DICE certificate.
    ///
    /// Note that implementing this method may not be needed if the client DICE certificate is not
    /// impacted by the changes rolled out for a recovery from compromise incident, even if
    /// override_stored_policy_for_instance method is implemented.
    fn override_stored_policy_for_client(
        &self,
        _instance_id: &InstanceIdentifier,
        _client_id: &ClientId,
        _stored_policy: &DicePolicy,
    ) -> Option<DicePolicy> {
        // Return None in the default implementation.
        None
    }
}

/// Trait defining RPC connection specific functionality required by AuthMgr BE
pub trait RpcConnection: Send {
    /// Return the transport ID of the instance that is on the other end of the connection
    fn get_peer_transport_id(&self) -> Result<TransportID, Error>;

    /// Store the information about the current stage of the authentication life cycle of the
    /// connection.
    fn set_current_auth_state(&mut self, auth_state: ConnectionAuthState);

    /// Return the current stage of the authentication life cycle of the connection.
    fn current_auth_state(&self) -> Result<&ConnectionAuthState, Error>;

    /// Return a mutable version of the current stage of the authentication life cycle of the
    /// connection.
    fn current_mut_auth_state(&mut self) -> Result<&mut ConnectionAuthState, Error>;
}

/// Trait defining the raw connection specific functionality required by AuthMgr BE.
/// This is the out-of-band connection setup between the AuthMgr FE and AuthMgr BE, to be handedover
/// for the communication between a client in the pvm and the trusted service in TEE.
/// The handingover of the connection from the AuthMgr BE to the trusted service happens once the
/// client is authorized. AuthMgr BE invokes the `handover_client_connection` method of the `Device`
/// trait by passing an object of this trait implementation. Once the connection - which usually is
/// represented by a file descriptor - is handed over to the trusted service, the AuthMgr BE vendor
/// code should make sure that its handle to the underlying file descriptor is closed, but the
/// underlying file description is still open for the client and the trusted service to be able to
/// continue communication.
pub trait RawConnection: Send {
    /// Return the transport ID of the instance that is on the other end of the connection
    fn get_peer_transport_id(&self) -> Result<TransportID, Error>;

    /// Return the raw file descriptor id of the underlying connection. This method is not called by
    /// the authmgr backend core library. Rather, this is added for use of the vendor
    /// implementations of `handover_client_connection` which is passed in an implementation of
    /// this `RawConnection` trait.
    ///
    /// Note that as per the Rust I/O safety guidelines:
    /// (<https://doc.rust-lang.org/stable/std/io/index.html#io-safety>) it is unsound to take an
    /// integer and treat it as a file descriptor. We refrain from using an `OwnedFd` here to
    /// preserve the no_std property of this crate. Therefore, the implementations should make sure
    /// that an object of this trait owns the file descriptor underlying the connection.
    ///
    /// Also note that we transfer the ownership of the object into this function to make sure this
    /// method cannot be called twice on the same object. Therefore, the implementation of this
    /// method should make sure that the object's destructor doesn't get called at the end of this
    /// method, in order to make sure that the underlying connection stays alive for the client and
    /// the trusted service to communicate.
    fn into_raw_fd(self: Box<Self>) -> i32;
}

/// The following traits define the storage related functionality for AuthMgr BE.
///
/// The AuthMgr BE needs to store three types of information:
/// 1) The latest global sequence number - this is used to assign a unique id for instances and
///    clients. Uniqueness is preserved across factory resets because this is stored in the
///    persistent storage. It is important to preserve the uniqueness across factory resets in order
///    to prevent "use-after-destroy" threats described in the AuthMgr threat model.
///
/// 2) Instance contexts - information related to an instance, such as the instance sequence number,
///    DICE policy, etc. The information contained in an instance context may vary depending on
///    whether the instance is persistent or not. The path to the storage of an instance context is
///    uniquely identified by the instance identifier - so that the storage artifact containing the
///    instance context can be queried during the authentication protocol, given the instance id -
///    which is usually extracted from the DICE chain of the instance.
///
/// 3) Client contexts - information related to a client in an instance, such as client sequence
///    number, DICE policy for the client's DICE certificate, etc. The information contained in a
///    client context may vary depending on whether the client is persistent or not. The path to the
///    storage of a client context is uniquely identified by the combination of the
///    instance identifier, instance sequence number and the client id - so that the storage
///    artifacts containing the client context can be queried during phase 2 of the protocol, given
///    the instance id, instance sequence number from phase 1 of the protocol and the client id
///    provided by the AuthMgr FE in phase 2.
///    TODO: b/443130600 - Optimization: Introduce the notion of a transaction and commit to the
///    Storage trait.
pub trait Storage: Send {
    /// Read data from given the file path. If the file path does not exist, return None.
    fn read(&self, file_path: &str) -> Result<Option<Vec<u8>>, Error>;

    /// Write the given data at the given file path.
    /// If WriteMode = OverwriteExisting, the intention is to update an existing file. It is
    /// important to make sure that all the existing data is discarded before writing the new data.
    /// If there is no existing file in the given path, return an error.
    /// If WriteMode = CreateExclusive, the intention is to create a new file. If a file already
    /// exists in the given file path, return an error.
    fn write(&mut self, file_path: &str, data: &[u8], write_mode: WriteMode) -> Result<(), Error>;

    /// Retrieve the list of file names from AuthMgrBE storage.
    /// This is mainly to identify the set of files to be deleted during maintenance tasks:
    /// e.g. deleting files containing instance/client contexts during reboot.
    fn list_file_names(&self) -> Result<Vec<String>, Error>;

    /// Delete the file with the given path from the storage.
    fn delete_file(&mut self, file_path: &str) -> Result<(), Error>;

    /// Following helper methods (with default implementations) are added as part of the trait
    /// because the underlying storage may have restrictions w.r.t the characters used in the
    /// file paths.
    /// Following is how the file paths for the three types of files are constructed in the
    /// helper methods that follow:
    /// 1. The file that stores the global sequence number:
    ///    "GLOBAL_SEQ_NUM"
    /// 2. The file(s) that store the instance contexts:
    ///    instance_context_file_prefix + storage_path_separator + hex_encoded_instance_id +
    ///    storage_path_separator + hex_encoded_byte_for_storage_mode
    /// 3. The file(s) that store the client contexts:
    ///    client_context_file_prefix + storage_path_separator + hex_encoded_instance_id +
    ///    storage_path_separator + hex_encoded_byte_for_storage_mode + storage_path_separator +
    ///    instance_seq_num + storage_path_separator + hex_encoded_client_id
    ///
    /// Helper method with a default implementation to build the file path for an instance context.
    fn build_storage_file_path_for_instance(
        &self,
        instance_id: &InstanceIdentifier,
        storage_mode: &StorageModeForPvm,
    ) -> Result<String, Error> {
        let instance_context_prefix = self.get_instance_context_storage_prefix();
        let instance_context_prefix_len = instance_context_prefix.len();
        let file_path_separator = self.get_authmgr_be_storage_path_separator();
        let file_path_separator_len = file_path_separator.len();

        let mut buffer = [0u8; INSTANCE_ID_HEX_ENCODED_SIZE];
        let hex_encoded_instance_id = hex_encode_into(&instance_id.0, &mut buffer)?;
        let mut path = String::new();
        let path_len = instance_context_prefix_len
            + file_path_separator_len
            + INSTANCE_ID_HEX_ENCODED_SIZE
            + file_path_separator_len
            + STORAGE_MODE_HEX_ENCODED_SIZE;
        path.try_reserve(path_len)?;
        path.push_str(instance_context_prefix);
        path.push_str(file_path_separator);
        path.push_str(hex_encoded_instance_id);
        path.push_str(file_path_separator);
        path.push_str(&hex::encode([*storage_mode as u8]));
        Ok(path)
    }

    /// Helper method with a default implementation to build the file path for a client context.
    fn build_storage_file_path_for_client(
        &self,
        instance_id: &InstanceIdentifier,
        storage_mode: &StorageModeForPvm,
        vm_seq_num: i64,
        client_id: &ClientId,
    ) -> Result<String, Error> {
        let client_context_prefix = self.get_client_context_storage_prefix();
        let client_context_prefix_len = client_context_prefix.len();
        let file_path_separator = self.get_authmgr_be_storage_path_separator();
        let file_path_separator_len = file_path_separator.len();

        let mut buffer_instance_id = [0u8; INSTANCE_ID_HEX_ENCODED_SIZE];
        let hex_encoded_instance_id = hex_encode_into(&instance_id.0, &mut buffer_instance_id)?;

        const HEX_ENCODED_CLIENT_ID_SIZE: usize = UUID_SIZE * 2;
        let mut buffer_client_id = [0u8; HEX_ENCODED_CLIENT_ID_SIZE];
        let hex_encoded_client_id = hex_encode_into(&client_id.0, &mut buffer_client_id)?;

        // Max number of bytes to insert an i64 value in a string
        const I64_STR_SIZE: usize = 20;
        let mut path = String::new();
        let path_len = client_context_prefix_len
            + file_path_separator_len
            + INSTANCE_ID_HEX_ENCODED_SIZE
            + file_path_separator_len
            + STORAGE_MODE_HEX_ENCODED_SIZE
            + file_path_separator_len
            + I64_STR_SIZE
            + file_path_separator_len
            + HEX_ENCODED_CLIENT_ID_SIZE;
        path.try_reserve(path_len)?;
        path.push_str(client_context_prefix);
        path.push_str(file_path_separator);
        path.push_str(hex_encoded_instance_id);
        path.push_str(file_path_separator);
        path.push_str(&hex::encode([*storage_mode as u8]));
        path.push_str(file_path_separator);
        write!(path, "{}", vm_seq_num).map_err(|e| {
            am_err!(InternalError, "failed to write vm sequence number to the file path: {:?}", e)
        })?;
        path.push_str(file_path_separator);
        path.push_str(hex_encoded_client_id);
        Ok(path)
    }

    /// Helper method with a default implementation to extract the metadata from the given
    /// instance/client context file name
    fn extract_metadata_from_context_file_name<'a>(
        &self,
        file_name: &'a str,
    ) -> Result<ContextFileNameMetaData<'a>, Error> {
        let file_path_components: Vec<&str> =
            file_name.split(self.get_authmgr_be_storage_path_separator()).collect();
        if file_path_components.len() < 3 {
            return Err(am_err!(
                InternalError,
                "given file name is not in the expected format of an instance context file
                 or a client context file."
            ));
        }
        let context_prefix = file_path_components[0];
        if context_prefix != self.get_instance_context_storage_prefix()
            && context_prefix != self.get_client_context_storage_prefix()
        {
            return Err(am_err!(
                InternalError,
                "given file name is neither a instance context file nor a client context file."
            ));
        }

        let hex_encoded_instance_id = (&file_path_components)[1];
        let instance_id_decoded = hex::decode(hex_encoded_instance_id)
            .map_err(|e| am_err!(InternalError, "failed to decode instance id: {:?}", e))?;
        let instance_id = InstanceIdentifier::try_new(&instance_id_decoded)?;

        let hex_encoded_storage_mode = (&file_path_components)[2];
        let mut buffer = [0u8; 1];
        hex::decode_to_slice(hex_encoded_storage_mode, &mut buffer)
            .map_err(|e| am_err!(InternalError, "failed to decode storage mode: {:?}", e))?;
        let storage_mode = StorageModeForPvm::try_from(buffer[0])?;
        Ok(ContextFileNameMetaData { context_prefix, instance_id, storage_mode })
    }

    /// Helper method to get the separator character used when constructing file paths.
    fn get_authmgr_be_storage_path_separator(&self) -> &'static str {
        const AUTHMGR_BE_STORAGE_SEPARATOR: &str = "-";
        AUTHMGR_BE_STORAGE_SEPARATOR
    }

    /// Helper method to get the file path for the storage location of the global sequence number.
    fn get_global_seq_num_storage_path(&self) -> &'static str {
        const GLOBAL_SEQ_NUM_STORAGE_PATH: &str = "GLOBAL_SEQ_NUM";
        GLOBAL_SEQ_NUM_STORAGE_PATH
    }

    /// Helper method to get the file path prefix for the storage of the instance contexts.
    fn get_instance_context_storage_prefix(&self) -> &'static str {
        const INSTANCE_CONTEXT_STORAGE_PREFIX: &str = "INSTANCE_CONTEXT";
        INSTANCE_CONTEXT_STORAGE_PREFIX
    }

    /// Helper method to get the file path prefix for the storage of the client contexts.
    fn get_client_context_storage_prefix(&self) -> &'static str {
        const CLIENT_CONTEXT_STORAGE_PREFIX: &str = "CLIENT_CONTEXT";
        CLIENT_CONTEXT_STORAGE_PREFIX
    }
}

/// An enum to express the storage write options.
pub enum WriteMode {
    /// Create the file and write to it, return an error if it already exists
    /// (i.e. overwrite = false)
    CreateExclusive,
    /// Overwrite an existing file, return an error if the file does not already exist
    /// (i.e. overwrite = true)
    OverwriteExisting,
}

/// We require the vendor to implement the Storage trait for both persistent and non-persistent
/// storage because this reduces the potential errors in the vendor code which otherwise would
/// have to handle a boolean passed to each trait method, indicating whether the method should
/// deal with the persistent or non persistent storage. We move that complexity to the generic
/// code by requiring the Storage trait to be implemented for the two types of storage.
/// TODO: b/399707150 - support non-persistent instances in the future.
/// Persistent Storage, inheriting the Storage trait.
pub trait PersistentStorage: Storage {}
