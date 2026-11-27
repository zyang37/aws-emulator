// SPDX-License-Identifier: CC0-1.0

//! The Region scope of the account's EBS snapshots, internet gateways, Elastic IP addresses,
//! NAT gateways, key pairs, launch templates and VPC endpoints: the ONE reading of "is this
//! resource one of the Region this request was signed for".
//!
//! EC2 is a regional service reached through a regional endpoint, so every one of these is a
//! resource of exactly one Region: a request signed for another Region neither sees it in a
//! report nor names it by id, and an id naming one is refused with the very sentence its
//! kind answers for an id no resource ever carried. Each kind is placed in its Region by the
//! fact that best states it:
//!
//! - a snapshot by the Region it was created in ([`super::SnapshotRecord::region`]) — a
//!   snapshot has no Availability Zone, and a copy lives in the Region the copy was made in;
//! - an internet gateway by the Region it was created in
//!   ([`ComAmazonawsEc2Amazonec2State::internet_gateway_region`]) — an unattached gateway
//!   belongs to no VPC to read one off;
//! - an Elastic IP address by its network border group ([`address_is_in_region`]), which is
//!   named for the Region it was allocated in ([`super::network_border_group_of_region`]);
//! - a NAT gateway by its VPC ([`ComAmazonawsEc2Amazonec2State::nat_gateway_region`]), the
//!   way a subnet or a route table is ([`ComAmazonawsEc2Amazonec2State::vpc_is_in_region`]);
//! - a key pair by the Region it was created in ([`super::KeyPairRecord::region`]);
//! - a launch template by the Region it was created in
//!   ([`super::LaunchTemplateRecord::region`]) — a template belongs to no VPC;
//! - a VPC endpoint by its VPC ([`ComAmazonawsEc2Amazonec2State::vpc_endpoint_is_in_region`]),
//!   the way a NAT gateway is.
//!
//! Split out of the [`crate::state`] module root so this one concern is a file of its own,
//! and re-exported from it, the way [`super::instance_record_in_region`] is.

use super::{
    network_border_group_of_region, ComAmazonawsEc2Amazonec2State, RecycledSnapshotRecord,
    SnapshotRecord,
};
use crate::ops::types::{Address, NatGateway, VpcEndpoint};

/// Whether the Elastic IP address `address` is one a request signed for `region` can see or
/// name.
///
/// An address is allocated from the network border group of the Region the allocating
/// request was signed for, and that group is named for the Region
/// ([`network_border_group_of_region`]) — so the group the record already carries is the
/// fact that places it, and an address the record names no group for belongs to no Region's
/// caller.
pub fn address_is_in_region(address: &Address, region: &str) -> bool {
    address.network_border_group.as_deref() == Some(network_border_group_of_region(region).as_str())
}

impl ComAmazonawsEc2Amazonec2State {
    /// The stored snapshot `snapshot_id` names IN `region`, or `None` when the account holds
    /// no snapshot of that id there — a snapshot of another Region is as absent to this
    /// request as an id no snapshot ever carried.
    pub fn snapshot_in_region(&self, region: &str, snapshot_id: &str) -> Option<&SnapshotRecord> {
        self.snapshots
            .get(snapshot_id)
            .filter(|record| record.is_in_region(region))
    }

    /// Whether the account holds a snapshot of `snapshot_id` in `region`.
    pub fn holds_snapshot_in_region(&self, region: &str, snapshot_id: &str) -> bool {
        self.snapshot_in_region(region, snapshot_id).is_some()
    }

    /// The Recycle Bin entry for the snapshot `snapshot_id` IN `region`, or `None`.
    ///
    /// The bin keeps the [`SnapshotRecord`] itself, so a recycled snapshot is in the Region
    /// it was in before it was deleted — and a restore gives it back to that same Region.
    pub fn recycled_snapshot_in_region(
        &self,
        region: &str,
        snapshot_id: &str,
    ) -> Option<&RecycledSnapshotRecord> {
        self.snapshots_in_recycle_bin
            .get(snapshot_id)
            .filter(|record| record.snapshot.is_in_region(region))
    }

    /// The Region the NAT gateway `gateway` is in: the Region of its VPC — named on the
    /// gateway itself, or else by the subnet it was created in.
    ///
    /// A NAT gateway belongs to ONE VPC, so it is placed in a Region the way the rest of the
    /// VPC-shaped half of this store is ([`Self::vpc_region`]) and the two can never be
    /// reported in different Regions. `None` for a gateway this store cannot place.
    pub fn nat_gateway_region(&self, gateway: &NatGateway) -> Option<&str> {
        let vpc_id = gateway.vpc_id.as_deref().or_else(|| {
            gateway
                .subnet_id
                .as_deref()
                .and_then(|subnet_id| self.subnets.get(subnet_id))
                .and_then(|subnet| subnet.vpc_id.as_deref())
        })?;
        self.vpc_region(vpc_id)
    }

    /// Whether the NAT gateway `gateway` is one a request signed for `region` can see or
    /// name.
    pub fn nat_gateway_is_in_region(&self, gateway: &NatGateway, region: &str) -> bool {
        self.nat_gateway_region(gateway) == Some(region)
    }

    /// The allocation id of the Elastic IP address `public_ip` IN `region`, or `None` when
    /// the account holds no such address there.
    ///
    /// [`Self::allocation_id_for_public_ip`] answers across every Region, which is what a
    /// MINT asks (a public address is unique everywhere); a request that NAMES an address by
    /// its public IP asks this one, so it resolves only an address of its own Region.
    pub fn allocation_id_for_public_ip_in_region(
        &self,
        region: &str,
        public_ip: &str,
    ) -> Option<String> {
        self.addresses
            .iter()
            .find(|(_, address)| {
                address.public_ip.as_deref() == Some(public_ip)
                    && address_is_in_region(address, region)
            })
            .map(|(allocation_id, _)| allocation_id.clone())
    }

    /// The Elastic IP address `allocation_id` names IN `region`, or `None`.
    pub fn address_in_region(&self, region: &str, allocation_id: &str) -> Option<&Address> {
        self.addresses
            .get(allocation_id)
            .filter(|address| address_is_in_region(address, region))
    }

    /// Whether the VPC endpoint `endpoint` is one a request signed for `region` can see or
    /// name: the Region of the VPC it was created in.
    ///
    /// A VPC endpoint belongs to ONE VPC — `CreateVpcEndpoint` requires `VpcId` — so it is
    /// placed in a Region the way the rest of the VPC-shaped half of this store is
    /// ([`Self::vpc_is_in_region`]), and the endpoint and its VPC can never be reported in
    /// different Regions. An endpoint this store cannot place is seen by no Region's caller.
    pub fn vpc_endpoint_is_in_region(&self, endpoint: &VpcEndpoint, region: &str) -> bool {
        self.vpc_is_in_region(endpoint.vpc_id.as_deref(), region)
    }

    /// The stored VPC endpoint `vpc_endpoint_id` names IN `region`, or `None` when the account
    /// holds no endpoint of that id there — an endpoint of another Region is as absent to
    /// this request as an id no endpoint ever carried.
    pub fn vpc_endpoint_in_region(&self, region: &str, vpc_endpoint_id: &str) -> Option<&VpcEndpoint> {
        self.vpc_endpoints
            .get(vpc_endpoint_id)
            .filter(|endpoint| self.vpc_endpoint_is_in_region(endpoint, region))
    }

    /// Whether the account holds a VPC endpoint of `vpc_endpoint_id` in `region`.
    pub fn holds_vpc_endpoint_in_region(&self, region: &str, vpc_endpoint_id: &str) -> bool {
        self.vpc_endpoint_in_region(region, vpc_endpoint_id).is_some()
    }

    /// Whether `resource_id` names a snapshot, an internet gateway, an Elastic IP address, a
    /// NAT gateway, a key pair, a launch template or a VPC endpoint this account holds in a
    /// Region OTHER than `region`.
    ///
    /// What `CreateTags` and `DeleteTags` ask before they resolve a resource: those resolve
    /// an id across the account's whole store, and an id of one of these kinds that is a
    /// resource of another Region is not one a request signed for `region` can name. `false`
    /// for an id of any other kind, and for an id this store holds nothing under — those are
    /// the tag operations' own questions.
    pub fn resource_is_of_another_region(&self, resource_id: &str, region: &str) -> bool {
        if let Some(record) = self.snapshots.get(resource_id) {
            return !record.is_in_region(region);
        }
        if self.internet_gateways.contains_key(resource_id) {
            return !self.internet_gateway_is_in_region(resource_id, region);
        }
        if let Some(address) = self.addresses.get(resource_id) {
            return !address_is_in_region(address, region);
        }
        if let Some(gateway) = self.nat_gateways.get(resource_id) {
            return !self.nat_gateway_is_in_region(gateway, region);
        }
        if let Some(record) = self.key_pairs.get(resource_id) {
            return !record.is_in_region(region);
        }
        if let Some(record) = self.launch_templates.get(resource_id) {
            return !record.is_in_region(region);
        }
        if let Some(endpoint) = self.vpc_endpoints.get(resource_id) {
            return !self.vpc_endpoint_is_in_region(endpoint, region);
        }
        false
    }
}
