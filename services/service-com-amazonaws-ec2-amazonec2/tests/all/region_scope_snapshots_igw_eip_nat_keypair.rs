// SPDX-License-Identifier: CC0-1.0

//! EBS snapshots, internet gateways, Elastic IP addresses, NAT gateways and key pairs are
//! REGIONAL resources: each is created in the Region its create was signed for, and a
//! request signed for another Region neither reports it (unfiltered, by a filter naming it,
//! or by id) nor acts on it — an id of another Region is refused with the not-found code of
//! its kind, exactly as an id no resource ever carried is. A key pair name is unique only
//! within its Region, so one name may be held once in each.
//!
//! Driven over `ec2Query` through the crate's shared [`super::ec2_query`] harness, signed
//! for each Region in turn.

use smithy_server_runtime::MultiServiceRouter;

use super::ec2_query::{call, element, elements, emulator, error_code, error_message, filters, indexed};

/// The Region every resource here is created in.
const HOME: &str = "us-east-1";
/// The Region that must see none of them.
const AWAY: &str = "eu-north-1";

fn p(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// One call that must be served, answering its body.
async fn ok(
    router: &MultiServiceRouter,
    region: &str,
    action: &str,
    params: &[(String, String)],
) -> String {
    let (status, body) = call(router, region, action, params).await;
    assert_eq!(status, 200, "{action} in {region}: {body}");
    body
}

/// One call that must be refused with `code`, answering the refusal's body.
async fn refused(
    router: &MultiServiceRouter,
    region: &str,
    action: &str,
    params: &[(String, String)],
    code: &str,
) -> String {
    let (status, body) = call(router, region, action, params).await;
    assert_eq!(status, 400, "{action} in {region} must be refused {code}: {body}");
    assert_eq!(error_code(&body), code, "{action} in {region}: {body}");
    body
}

/// One kind's Describe read, three ways: the account-wide report, a filter naming the id,
/// and the id named directly.
struct Describe {
    action: &'static str,
    id_member: &'static str,
    id_filter: &'static str,
    reported: &'static str,
    not_found: &'static str,
    /// Extra members every call of the describe carries (`OwnerId.1=self` for snapshots,
    /// so the public catalogue is not part of the report).
    always: Vec<(String, String)>,
}

impl Describe {
    async fn assert_visible_only_in_home(&self, router: &MultiServiceRouter, id: &str) {
        // Present in the Region it was created in, by every form.
        let body = ok(router, HOME, self.action, &self.always).await;
        assert!(
            elements(&body, self.reported).contains(&id.to_string()),
            "{} in {HOME} omits its own {id}: {body}",
            self.action
        );
        let mut by_id = self.always.clone();
        by_id.extend(indexed(self.id_member, &[id]));
        let body = ok(router, HOME, self.action, &by_id).await;
        assert_eq!(elements(&body, self.reported), vec![id.to_string()], "{body}");

        // Absent from the other Region's account-wide report and from a filter naming it.
        let body = ok(router, AWAY, self.action, &self.always).await;
        assert!(
            !elements(&body, self.reported).contains(&id.to_string()),
            "{} in {AWAY} leaks {id} of {HOME}: {body}",
            self.action
        );
        let mut by_filter = self.always.clone();
        by_filter.extend(filters(&[(self.id_filter, &[id])]));
        let body = ok(router, AWAY, self.action, &by_filter).await;
        assert!(
            elements(&body, self.reported).is_empty(),
            "{} in {AWAY} filtered on {id} must match nothing: {body}",
            self.action
        );

        // Named by id from the other Region, refused as an id no resource carried.
        refused(router, AWAY, self.action, &by_id, self.not_found).await;
    }
}

/// A VPC and one subnet of it in `region`, as `(vpc_id, subnet_id)`.
async fn network(router: &MultiServiceRouter, region: &str) -> (String, String) {
    let body = ok(router, region, "CreateVpc", &[p("CidrBlock", "10.20.0.0/16")]).await;
    let vpc_id = element(&body, "vpcId").expect("CreateVpc returns a vpcId");
    let body = ok(
        router,
        region,
        "CreateSubnet",
        &[
            p("VpcId", &vpc_id),
            p("CidrBlock", "10.20.1.0/24"),
            p("AvailabilityZone", &format!("{region}a")),
        ],
    )
    .await;
    let subnet_id = element(&body, "subnetId").expect("CreateSubnet returns a subnetId");
    (vpc_id, subnet_id)
}

#[tokio::test]
async fn snapshots_are_scoped_to_the_region_they_were_created_in() {
    let (router, _engine) = emulator();
    let body = ok(
        &router,
        HOME,
        "CreateVolume",
        &[p("AvailabilityZone", &format!("{HOME}a")), p("Size", "1")],
    )
    .await;
    let volume_id = element(&body, "volumeId").expect("CreateVolume returns a volumeId");
    let body = ok(&router, HOME, "CreateSnapshot", &[p("VolumeId", &volume_id)]).await;
    let snapshot_id = element(&body, "snapshotId").expect("CreateSnapshot returns a snapshotId");

    Describe {
        action: "DescribeSnapshots",
        id_member: "SnapshotId",
        id_filter: "snapshot-id",
        reported: "snapshotId",
        not_found: "InvalidSnapshot.NotFound",
        always: vec![p("Owner.1", "self")],
    }
    .assert_visible_only_in_home(&router, &snapshot_id)
    .await;

    // Nothing in the other Region can act on it or restore from it.
    refused(&router, AWAY, "DeleteSnapshot", &[p("SnapshotId", &snapshot_id)], "InvalidSnapshot.NotFound").await;
    refused(
        &router,
        AWAY,
        "CreateTags",
        &[p("ResourceId.1", &snapshot_id), p("Tag.1.Key", "k"), p("Tag.1.Value", "v")],
        "InvalidSnapshot.NotFound",
    )
    .await;
    let (status, body) = call(
        &router,
        AWAY,
        "CreateVolume",
        &[p("AvailabilityZone", &format!("{AWAY}a")), p("SnapshotId", &snapshot_id)],
    )
    .await;
    assert_eq!(status, 400, "a volume of {AWAY} cannot restore {HOME}'s snapshot: {body}");
    // A snapshot cannot be taken in one Region of a volume of another.
    refused(&router, AWAY, "CreateSnapshot", &[p("VolumeId", &volume_id)], "InvalidVolume.NotFound").await;

    // A copy names its source by SourceRegion, and lands in the Region the copy is made in:
    // the id is no snapshot of the Region the request says it is in, which `CopySnapshot`
    // answers with its own refusal of a source it cannot resolve.
    refused(
        &router,
        AWAY,
        "CopySnapshot",
        &[p("SourceRegion", AWAY), p("SourceSnapshotId", &snapshot_id)],
        "InvalidParameterValue",
    )
    .await;
    let body = ok(
        &router,
        AWAY,
        "CopySnapshot",
        &[p("SourceRegion", HOME), p("SourceSnapshotId", &snapshot_id)],
    )
    .await;
    let copy_id = element(&body, "snapshotId").expect("CopySnapshot returns a snapshotId");
    let away = ok(&router, AWAY, "DescribeSnapshots", &[p("Owner.1", "self")]).await;
    assert_eq!(elements(&away, "snapshotId"), vec![copy_id.clone()], "{away}");
    let home = ok(&router, HOME, "DescribeSnapshots", &[p("Owner.1", "self")]).await;
    assert!(!elements(&home, "snapshotId").contains(&copy_id), "{home}");

    // Still the home Region's, untouched by everything above.
    ok(&router, HOME, "DeleteSnapshot", &[p("SnapshotId", &snapshot_id)]).await;
}

#[tokio::test]
async fn internet_gateways_are_scoped_to_the_region_they_were_created_in() {
    let (router, _engine) = emulator();
    let body = ok(&router, HOME, "CreateInternetGateway", &[]).await;
    let igw = element(&body, "internetGatewayId").expect("CreateInternetGateway returns an id");

    let describe = Describe {
        action: "DescribeInternetGateways",
        id_member: "InternetGatewayId",
        id_filter: "internet-gateway-id",
        reported: "internetGatewayId",
        not_found: "InvalidInternetGatewayID.NotFound",
        always: Vec::new(),
    };
    describe.assert_visible_only_in_home(&router, &igw).await;

    let (home_vpc, _) = network(&router, HOME).await;
    let (away_vpc, _) = network(&router, AWAY).await;
    // The gateway cannot be attached from the other Region, even to that Region's own VPC,
    // and a VPC of another Region is not one a gateway can be attached to.
    refused(
        &router,
        AWAY,
        "AttachInternetGateway",
        &[p("InternetGatewayId", &igw), p("VpcId", &away_vpc)],
        "InvalidInternetGatewayID.NotFound",
    )
    .await;
    refused(
        &router,
        HOME,
        "AttachInternetGateway",
        &[p("InternetGatewayId", &igw), p("VpcId", &away_vpc)],
        "InvalidVpcID.NotFound",
    )
    .await;
    refused(&router, AWAY, "DeleteInternetGateway", &[p("InternetGatewayId", &igw)], "InvalidInternetGatewayID.NotFound").await;

    // Attached in its own Region, it stays invisible to the other.
    ok(&router, HOME, "AttachInternetGateway", &[p("InternetGatewayId", &igw), p("VpcId", &home_vpc)]).await;
    describe.assert_visible_only_in_home(&router, &igw).await;
    refused(
        &router,
        AWAY,
        "DetachInternetGateway",
        &[p("InternetGatewayId", &igw), p("VpcId", &home_vpc)],
        "InvalidInternetGatewayID.NotFound",
    )
    .await;
    ok(&router, HOME, "DetachInternetGateway", &[p("InternetGatewayId", &igw), p("VpcId", &home_vpc)]).await;
    ok(&router, HOME, "DeleteInternetGateway", &[p("InternetGatewayId", &igw)]).await;
}

#[tokio::test]
async fn elastic_ip_addresses_are_scoped_to_the_region_they_were_allocated_in() {
    let (router, _engine) = emulator();
    let body = ok(&router, HOME, "AllocateAddress", &[p("Domain", "vpc")]).await;
    let allocation_id = element(&body, "allocationId").expect("AllocateAddress returns an id");
    let public_ip = element(&body, "publicIp").expect("AllocateAddress returns an address");

    Describe {
        action: "DescribeAddresses",
        id_member: "AllocationId",
        id_filter: "allocation-id",
        reported: "allocationId",
        not_found: "InvalidAllocationID.NotFound",
        always: Vec::new(),
    }
    .assert_visible_only_in_home(&router, &allocation_id)
    .await;
    // Named by its address from the other Region, it names nothing there either.
    refused(&router, AWAY, "DescribeAddresses", &indexed("PublicIp", &[&public_ip]), "InvalidAddress.NotFound").await;

    refused(&router, AWAY, "ReleaseAddress", &[p("AllocationId", &allocation_id)], "InvalidAllocationID.NotFound").await;
    refused(
        &router,
        AWAY,
        "AssociateAddress",
        &[p("AllocationId", &allocation_id), p("InstanceId", "i-0123456789abcdef0")],
        "InvalidAllocationID.NotFound",
    )
    .await;
    ok(&router, HOME, "ReleaseAddress", &[p("AllocationId", &allocation_id)]).await;
}

#[tokio::test]
async fn nat_gateways_are_scoped_to_the_region_of_their_vpc() {
    let (router, _engine) = emulator();
    let (_, home_subnet) = network(&router, HOME).await;
    let body = ok(&router, HOME, "AllocateAddress", &[p("Domain", "vpc")]).await;
    let allocation_id = element(&body, "allocationId").expect("AllocateAddress returns an id");

    // Neither the subnet nor the address of another Region can carry a NAT gateway here.
    let body = ok(&router, AWAY, "AllocateAddress", &[p("Domain", "vpc")]).await;
    let away_allocation = element(&body, "allocationId").expect("AllocateAddress returns an id");
    refused(
        &router,
        AWAY,
        "CreateNatGateway",
        &[p("SubnetId", &home_subnet), p("AllocationId", &away_allocation)],
        "InvalidSubnetID.NotFound",
    )
    .await;
    let (_, away_subnet) = network(&router, AWAY).await;
    refused(
        &router,
        AWAY,
        "CreateNatGateway",
        &[p("SubnetId", &away_subnet), p("AllocationId", &allocation_id)],
        "InvalidAllocationID.NotFound",
    )
    .await;

    let body = ok(
        &router,
        HOME,
        "CreateNatGateway",
        &[p("SubnetId", &home_subnet), p("AllocationId", &allocation_id)],
    )
    .await;
    let nat = element(&body, "natGatewayId").expect("CreateNatGateway returns an id");

    Describe {
        action: "DescribeNatGateways",
        id_member: "NatGatewayId",
        id_filter: "nat-gateway-id",
        reported: "natGatewayId",
        not_found: "NatGatewayNotFound",
        always: Vec::new(),
    }
    .assert_visible_only_in_home(&router, &nat)
    .await;
    refused(&router, AWAY, "DeleteNatGateway", &[p("NatGatewayId", &nat)], "NatGatewayNotFound").await;
    ok(&router, HOME, "DeleteNatGateway", &[p("NatGatewayId", &nat)]).await;
}

#[tokio::test]
async fn key_pairs_are_scoped_to_the_region_they_were_created_in() {
    let (router, _engine) = emulator();
    let name = "region-scoped-key";
    let body = ok(&router, HOME, "CreateKeyPair", &[p("KeyName", name)]).await;
    let home_id = element(&body, "keyPairId").expect("CreateKeyPair returns a keyPairId");

    Describe {
        action: "DescribeKeyPairs",
        id_member: "KeyPairId",
        id_filter: "key-pair-id",
        reported: "keyPairId",
        not_found: "InvalidKeyPair.NotFound",
        always: Vec::new(),
    }
    .assert_visible_only_in_home(&router, &home_id)
    .await;

    // By name from the other Region: the exact refusal EC2 answers for a name it holds no
    // key pair under.
    let body =
        refused(&router, AWAY, "DescribeKeyPairs", &indexed("KeyName", &[name]), "InvalidKeyPair.NotFound").await;
    assert_eq!(error_message(&body), format!("The key pair '{name}' does not exist"), "{body}");
    // A launch in the other Region cannot name it either.
    refused(
        &router,
        AWAY,
        "RunInstances",
        &[
            p("ImageId", "ami-0123456789abcdef0"),
            p("MinCount", "1"),
            p("MaxCount", "1"),
            p("KeyName", name),
        ],
        "InvalidKeyPair.NotFound",
    )
    .await;

    // The same name is free in the other Region, and the two pairs coexist.
    let body = ok(&router, AWAY, "CreateKeyPair", &[p("KeyName", name)]).await;
    let away_id = element(&body, "keyPairId").expect("CreateKeyPair returns a keyPairId");
    assert_ne!(home_id, away_id);
    for (region, own) in [(HOME, &home_id), (AWAY, &away_id)] {
        let body = ok(&router, region, "DescribeKeyPairs", &indexed("KeyName", &[name])).await;
        assert_eq!(elements(&body, "keyPairId"), vec![own.clone()], "{region}: {body}");
    }
    // A second create of the name in the SAME Region is still a duplicate.
    refused(&router, HOME, "CreateKeyPair", &[p("KeyName", name)], "InvalidKeyPair.Duplicate").await;

    // Deleting the name in one Region leaves the other Region's pair alone.
    ok(&router, AWAY, "DeleteKeyPair", &[p("KeyName", name)]).await;
    let body = ok(&router, HOME, "DescribeKeyPairs", &indexed("KeyName", &[name])).await;
    assert_eq!(elements(&body, "keyPairId"), vec![home_id.clone()], "{body}");
    refused(&router, AWAY, "DescribeKeyPairs", &indexed("KeyName", &[name]), "InvalidKeyPair.NotFound").await;
}
