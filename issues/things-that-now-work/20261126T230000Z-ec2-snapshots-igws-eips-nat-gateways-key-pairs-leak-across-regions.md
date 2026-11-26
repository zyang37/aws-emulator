Issue-Severity: HIGH
Issue-Shape-Id: com.amazonaws.ec2#AmazonEC2
Issue-Related: 20261111T133150Z-ec2-4-net-new-causes-resources-leak-across.md
Issue-Related: 20261104T142958Z-ec2-regional-endpoints-share-one-store-cross-region.md
Issue-Commit: 92ab2a453e504dbe3d76381ebf2c40ca0a44327e

# ec2: EBS snapshots, internet gateways, Elastic IPs, NAT gateways and key pairs leak and collide across Regions

> _Note: this issue was identified against the code base at commit `92ab2a453e504dbe3d76381ebf2c40ca0a44327e`. If you are an issue fixer working on this, the code base you are currently working in can have drifted, so you might need to trace the issue back to the current code base._

## Operation
DescribeSnapshots, DescribeInternetGateways, DescribeAddresses, DescribeNatGateways, DescribeKeyPairs

## Description
VPCs, subnets, security groups, route tables, instances and network interfaces were already scoped to the Region a request is signed for. Five more resource kinds were not: they live in one account-wide store and every regional endpoint read and resolved them as its own. This is the part of cause 1 of `issues/things-that-do-not-work/20261111T133150Z-ec2-4-net-new-causes-resources-leak-across.md` that covers key pairs, and the same shared-store symptom as cause 1 of `issues/things-that-do-not-work/20261104T142958Z-ec2-regional-endpoints-share-one-store-cross-region.md`, for these kinds. Both issues bundle other causes (ImportKeyPair RSA-3072, the public IPv4 on a default launch, SSM registration, the default VPC's internet route, MapPublicIpOnLaunch, the private IPv4 shared across Regions), so they stay open.

AWS: EBS snapshots, internet gateways, Elastic IP addresses, NAT gateways and key pairs are all Regional. A Describe* call in Region B does not return Region A's resources: unfiltered, filtered by id, or by id. If you name Region A's id in Region B, EC2 refuses it with the not-found code for that kind: `InvalidSnapshot.NotFound`, `InvalidInternetGatewayID.NotFound`, `InvalidAllocationID.NotFound`, `NatGatewayNotFound`, or `InvalidKeyPair.NotFound` with "The key pair '<name>' does not exist". A key pair name is unique within one Region only, so `CreateKeyPair(KeyName=x)` works in both A and B.

Emulator (before the fix): `DescribeSnapshots(Owner=self)`, `DescribeInternetGateways`, `DescribeAddresses` and `DescribeNatGateways` in Region B listed Region A's resources. ById lookups from B succeeded. Mutating calls from B acted on A's resources, including delete, attach, detach, release, associate, copy and tag. `CreateKeyPair` of a name that Region A already held failed in Region B with `InvalidKeyPair.Duplicate`, and `DescribeKeyPairs` in B returned A's key pair.

Fix (EC2 state and handlers):
- Snapshots: `SnapshotRecord` now records the Region it was created in (`insert_snapshot` takes the Region). This covers CreateSnapshot, CreateSnapshots, CopySnapshot and CopyImage, which use the destination Region, and ImportSnapshot. The Recycle Bin keeps the record, so a restore returns the snapshot to the same Region. The following calls resolve snapshots only within the request's Region: DescribeSnapshots, DeleteSnapshot, DescribeSnapshotTierStatus, ModifySnapshotTier, the attribute calls, Enable/DisableFastSnapshotRestores, ListSnapshotsInRecycleBin, RestoreSnapshotFromRecycleBin, CreateVolume(SnapshotId), RegisterImage block-device mappings and CreateReplaceRootVolumeTask. CopySnapshot resolves its source in `SourceRegion`. CreateSnapshot and CreateSnapshots refuse a volume or instance of another Region.
- Internet gateways: a Region index (`internet_gateway_regions`) is written at create time. A gateway with no index entry falls back to its attached VPC's Region. Describe, Attach, Detach and Delete are scoped to the request's Region, and Attach/Detach also refuse a VPC of another Region with `InvalidVpcID.NotFound`.
- Elastic IPs: an address's Region comes from its `NetworkBorderGroup`, which is named for the Region it was allocated in. The following calls are scoped to the request's Region: DescribeAddresses (by allocation id and by public IP), DescribeAddressesAttribute, Release/Associate/DisassociateAddress, Modify/ResetAddressAttribute, Enable/DisableAddressTransfer, and the allocations named by CreateNatGateway and AssociateNatGatewayAddress. AssociateAddress also refuses a network interface of another Region.
- NAT gateways: a gateway's Region is its VPC's, read from the gateway's own VpcId or else from its subnet's VPC. Describe, Delete and the address calls resolve gateways only within the request's Region. CreateNatGateway refuses a subnet of another Region with `InvalidSubnetID.NotFound`.
- Key pairs: `KeyPairRecord` records its Region. Name uniqueness, Create/Import/Delete/DescribeKeyPairs, and the KeyName of RunInstances and RequestSpotFleet are all per Region.
- CreateTags and DeleteTags refuse an id of one of these five kinds that belongs to another Region.

Covered by `services/service-com-amazonaws-ec2-amazonec2/tests/all/region_scope_snapshots_igw_eip_nat_keypair.rs`.

Not covered: snapshots that only the EBS direct APIs hold, the public AMI-catalogue snapshots, DescribeFastSnapshotRestores, and the address-transfer and move-address reads.

## Steps to Reproduce
1. CreateVolume and then CreateSnapshot in us-east-1. Call DescribeSnapshots(Owner=self) in eu-north-1 three ways: unfiltered, with `Filter snapshot-id=<id>`, and with `SnapshotId=<id>`. Expect the first two to return no snapshot and the third to fail with `InvalidSnapshot.NotFound`.
2. Run CreateInternetGateway in us-east-1, then DescribeInternetGateways in eu-north-1 unfiltered, filtered and by id. Expect `InvalidInternetGatewayID.NotFound` by id. AttachInternetGateway from eu-north-1 should fail the same way.
3. AllocateAddress(Domain=vpc) in us-east-1, then DescribeAddresses in eu-north-1. Expect `InvalidAllocationID.NotFound` by allocation id and `InvalidAddress.NotFound` by public IP.
4. CreateVpc and CreateSubnet in us-east-1, then AllocateAddress and CreateNatGateway there. Call DescribeNatGateways in eu-north-1 and expect `NatGatewayNotFound` by id. CreateNatGateway in eu-north-1 with the us-east-1 subnet should fail with `InvalidSubnetID.NotFound`.
5. CreateKeyPair(KeyName=x) in us-east-1, then DescribeKeyPairs(KeyNames=[x]) in eu-north-1. Expect `InvalidKeyPair.NotFound` "The key pair 'x' does not exist". CreateKeyPair(KeyName=x) in eu-north-1 should then succeed, and each Region should describe only its own pair.
