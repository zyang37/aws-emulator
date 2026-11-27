Issue-Severity: HIGH
Issue-Shape-Id: com.amazonaws.efs#MagnolioAPIService_v20150201
Issue-Commit: b77f2167bb6e961d2d908aaba863f7191c5c1322

# efs: file systems, mount targets and access points leak across Regions

> _Note: this issue was identified against the code base at commit `b77f2167bb6e961d2d908aaba863f7191c5c1322`. If you are an issue fixer working on this, the code base you are currently working in can have drifted, so you might need to trace the issue back to the current code base._

## Operation
DescribeFileSystems, DescribeMountTargets, DescribeAccessPoints, DescribeReplicationConfigurations

## Description
EFS kept file systems, mount targets and access points in one account-wide store, and every regional endpoint read and resolved that store as its own. As a result, DescribeFileSystems in any Region listed every Region's file systems, and each record's ARN still named the Region it had been created in.

AWS: Amazon EFS is a regional service. Call DescribeFileSystems in Region B and it does not return Region A's file systems, whether unfiltered, by FileSystemId or by CreationToken. If you name Region A's file system by id in Region B, the call fails with `FileSystemNotFound` and "File system '<id>' does not exist.", exactly as an id that never existed does. The same holds for a mount target (`MountTargetNotFound`) and an access point (`AccessPointNotFound`). A CreationToken, and an access point's ClientToken, are unique within one Region only. The published quota is per Region: "File systems per account, per Region: 1,000".

Emulator (before the fix): a file system created in us-east-1 appeared in DescribeFileSystems in us-west-2 and every other Region, and it could be read, updated, tagged, given policies, mounted, replicated or deleted from any of them. Mount targets and access points resolved by id from any Region, and an unfiltered DescribeAccessPoints listed every Region's access points. A CreationToken used in one Region made CreateFileSystem in another Region answer `FileSystemAlreadyExists` with the first Region's id. The 1,000-file-system quota counted every Region together.

Fix (EFS state and handlers):
- How each resource is placed in a Region:
  - A file system is in the Region its ARN was minted for (`FileSystem::region`): the creating request's Region, or the destination Region a replication configuration created it in.
  - An access point is in the Region of its ARN.
  - A mount target is in the Region of its Availability Zone, which is its file system's Region.
- New state lookups: `file_system_in_region(_mut)`, `holds_file_system_in_region`, `file_system_count_in_region`, `mount_target_in_region(_mut)` and `access_point_in_region(_mut)`. `tags_of`, `tagged_record_mut` and `access_points_of` now take the Region.
- Lookups by file system id resolve only in the request's Region in: DescribeFileSystems, UpdateFileSystem, DeleteFileSystem, Put/Describe/DeleteFileSystemPolicy, Put/DescribeBackupPolicy, Put/DescribeLifecycleConfiguration, UpdateFileSystemProtection, DescribeTags, CreateTags, DeleteTags, TagResource, UntagResource, ListTagsForResource, CreateMountTarget, CreateAccessPoint, DescribeMountTargets and DescribeAccessPoints. CreateReplicationConfiguration resolves its source the same way.
- Lookups by mount target id resolve only in the request's Region in: DescribeMountTargets, DescribeMountTargetSecurityGroups, ModifyMountTargetSecurityGroups and DeleteMountTarget.
- Lookups by access point id resolve only in the request's Region in: DescribeAccessPoints, DeleteAccessPoint and the tag operations.
- Unfiltered listings report the request's Region alone.
- CreationTokens and ClientTokens are now keyed by (Region, token).
- The file-system quota is counted per Region, in both CreateFileSystem and the replication destination create.
- Replication configurations: one is reported, and can be deleted, from the Region of either side (`ReplicationConfiguration::is_seen_in`). A Region holding neither side reports no configuration (`ReplicationNotFound`) and refuses the delete with `FileSystemNotFound`. An existing destination is still resolved account-wide, because it is the one file system a request may name in another Region, and the existing check that its Region matches `Destinations[0].Region` still applies.

Covered by `services/service-com-amazonaws-efs-magnolioapiservice-v20150201/tests/all/region_scope_file_systems.rs`. One existing test read cross-Region replication destinations through the source Region's endpoint, and now reads each through its own Region: `replication_configuration.rs::each_destination_form_mints_the_file_system_it_asks_for`.

Not covered: the data-plane accessors other services call by id or ARN (`mount_file_system`, `mount_access_point`, `access_point_root`, `access_point_owner`, `nfs_client_programs`), which Lambda, ECS and SSM use. They take no Region today, so scoping them means changing those callers.

## Steps to Reproduce
1. Call CreateFileSystem(CreationToken=t) in us-east-1, then DescribeFileSystems in us-west-2 three ways: unfiltered, with `CreationToken=t`, and with `FileSystemId=<id>`. Expect no file system from the first two, and `FileSystemNotFound` "File system '<id>' does not exist." from the third.
2. From us-west-2, call UpdateFileSystem, DeleteFileSystem, PutFileSystemPolicy, TagResource and CreateAccessPoint on the us-east-1 id. Also call CreateMountTarget with a us-west-2 subnet. Expect `FileSystemNotFound` from each, and expect the file system to be unchanged in us-east-1.
3. Call CreateFileSystem(CreationToken=t) in us-west-2. Expect a new file system, not `FileSystemAlreadyExists`.
4. Create a mount target and an access point in us-east-1. From us-west-2, call DescribeMountTargets(MountTargetId), DeleteMountTarget, DescribeAccessPoints(AccessPointId) and DeleteAccessPoint. Expect `MountTargetNotFound` and `AccessPointNotFound`, and expect an unfiltered DescribeAccessPoints in us-west-2 to be empty.
5. In us-east-1, call CreateReplicationConfiguration with Destinations=[{Region: us-west-2}]. Expect DescribeReplicationConfigurations in both us-east-1 and us-west-2 to report it, and in eu-west-1 to report nothing. The destination file system should be described in us-west-2 only.
