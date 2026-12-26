use crate::ffi::vmnet::*;
use crate::xpc_data::XpcData;

use enum_iterator::{all, Sequence};
use lazy_static::lazy_static;

use std::collections::HashMap;
use std::ffi::{CStr, CString};

use std::os::raw::c_char;

use uuid::Uuid;
use vmnet_derive::Vmnet;
use xpc::message::Dictionary;
use xpc::object::Object;
use xpc::rc::Retained;
use xpc::sys::xpc_object_t;

lazy_static! {
    static ref VMNET_KEY_TO_PARAMETER_KIND: HashMap<String, ParameterKind> = all::<ParameterKind>()
        .map(|parameter_kind| { (parameter_kind.vmnet_key(), parameter_kind) })
        .collect();
}

/// Dictionary of retrieved parameters.
pub struct Parameters {
    xdict: Retained<Dictionary>,
}

/// A single parameter with its value.
#[derive(Debug, Vmnet)]
pub enum Parameter {
    #[vmnet(ffi = "vmnet_operation_mode_key")]
    OperationMode(u64),
    #[vmnet(ffi = "vmnet_mac_address_key")]
    MACAddress(String),
    #[vmnet(ffi = "vmnet_allocate_mac_address_key")]
    AllocateMACAddress(bool),
    #[vmnet(ffi = "vmnet_mtu_key")]
    MTU(u64),
    #[vmnet(ffi = "vmnet_interface_id_key")]
    InterfaceID(Uuid),
    #[vmnet(ffi = "vmnet_max_packet_size_key")]
    MaxPacketSize(u64),
    #[vmnet(ffi = "vmnet_read_max_packets_key")]
    ReadMaxPackets(u64),
    #[vmnet(ffi = "vmnet_write_max_packets_key")]
    WriteMaxPackets(u64),
    #[vmnet(ffi = "vmnet_enable_checksum_offload_key")]
    EnableChecksumOffload(bool),
    #[vmnet(ffi = "vmnet_enable_isolation_key")]
    EnableIsolation(bool),
    #[vmnet(ffi = "vmnet_enable_tso_key")]
    EnableTSO(bool),
    #[vmnet(ffi = "vmnet_network_identifier_key")]
    NetworkIdentifier(Uuid),
    #[vmnet(ffi = "vmnet_host_ip_address_key")]
    HostIPAddress(String),
    #[vmnet(ffi = "vmnet_host_ipv6_address_key")]
    HostIP6Address(String),
    #[vmnet(ffi = "vmnet_host_subnet_mask_key")]
    HostSubnetMask(String),
    #[vmnet(ffi = "vmnet_nat66_prefix_key")]
    NAT66Prefix(String),
    #[vmnet(ffi = "vmnet_shared_interface_name_key")]
    SharedInterfaceName(String),
    #[vmnet(ffi = "vmnet_start_address_key")]
    StartAddress(String),
    #[vmnet(ffi = "vmnet_end_address_key")]
    EndAddress(String),
    #[vmnet(ffi = "vmnet_subnet_mask_key")]
    SubnetMask(String),
    /// The estimated number of packets available to be read.
    #[vmnet(ffi = "vmnet_estimated_packets_available_key")]
    EstimatedPacketsAvailable(u64),
}

impl Parameters {
    /// Retains a dictionary that vmnet passed to a callback, or stands in an empty one for null.
    ///
    /// # Safety
    ///
    /// `xdict` must be null or a live XPC dictionary that holds no data objects, and nothing may
    /// change it while the returned value exists.
    pub(crate) unsafe fn from_xpc(xdict: xpc_object_t) -> Self {
        if xdict.is_null() {
            return Parameters {
                xdict: Dictionary::builder().build(),
            };
        }

        // SAFETY: The caller guarantees a live dictionary that stays unchanged. Reading data
        // objects early, as `from_ptr` asks for, doesn't apply because there are none
        let xdict = unsafe { Object::from_ptr(xdict) };

        Parameters {
            xdict: xdict
                .downcast_ref::<Dictionary>()
                .expect("vmnet parameters should be a dictionary")
                .to_owned(),
        }
    }

    pub fn get(&self, key: ParameterKind) -> Option<Parameter> {
        let vmnet_key = CString::new(key.vmnet_key()).unwrap();
        let xpc_data = XpcData::from_value(self.xdict.get(&vmnet_key)?)?;
        key.parse(xpc_data)
    }
}

impl From<&Parameters> for Vec<Parameter> {
    fn from(parameters: &Parameters) -> Self {
        parameters
            .xdict
            .iter()
            .filter_map(|(key, value)| {
                let parameter_kind = VMNET_KEY_TO_PARAMETER_KIND.get(key.to_str().ok()?)?;
                parameter_kind.parse(XpcData::from_value(value)?)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_round_trip() {
        let interface_id = Uuid::new_v4();
        let xdict = [
            Parameter::MTU(1500),
            Parameter::MACAddress("02:00:00:00:00:01".to_string()),
            Parameter::EnableTSO(true),
            Parameter::InterfaceID(interface_id),
        ]
        .into_iter()
        .fold(Dictionary::builder(), |xdict, parameter| {
            let key = ParameterKind::from(&parameter).vmnet_key();
            XpcData::from(parameter).insert_into(xdict, &key)
        })
        // Values that no parameter can hold are skipped
        .insert(c"vmnet_unknown", 1_u64)
        .try_insert(&ParameterKind::MaxPacketSize.vmnet_key(), -1_i64)
        .unwrap()
        .build();

        // SAFETY: The dictionary is live, holds no data objects and never changes
        let parameters = unsafe { Parameters::from_xpc(xdict.as_ptr()) };
        drop(xdict);

        assert!(matches!(
            parameters.get(ParameterKind::MTU),
            Some(Parameter::MTU(1500))
        ));
        assert!(matches!(
            parameters.get(ParameterKind::MACAddress),
            Some(Parameter::MACAddress(address)) if address == "02:00:00:00:00:01"
        ));
        assert!(matches!(
            parameters.get(ParameterKind::EnableTSO),
            Some(Parameter::EnableTSO(true))
        ));
        assert!(matches!(
            parameters.get(ParameterKind::InterfaceID),
            Some(Parameter::InterfaceID(id)) if id == interface_id
        ));
        assert!(parameters.get(ParameterKind::StartAddress).is_none());
        assert!(parameters.get(ParameterKind::MaxPacketSize).is_none());
        assert_eq!(Vec::<Parameter>::from(&parameters).len(), 4);
    }

    #[test]
    fn null_dictionary_has_no_parameters() {
        // SAFETY: Null is allowed
        let parameters = unsafe { Parameters::from_xpc(std::ptr::null_mut()) };

        assert!(parameters.get(ParameterKind::MTU).is_none());
        assert!(Vec::<Parameter>::from(&parameters).is_empty());
    }
}
