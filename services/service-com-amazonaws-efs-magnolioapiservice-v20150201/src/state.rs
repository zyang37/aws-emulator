// SPDX-License-Identifier: CC0-1.0

//! Engine state for the com-amazonaws-efs-magnolioapiservice-v20150201 service.
//!
//! One lock-guarded struct per engine, reached through [`service_state`]. It holds the
//! file systems, the creation tokens they were made idempotent by, their mount targets
//! and access points — plus the counter every `fs-`/`fsmt-`/`fsap-`/`eni-` id is minted
//! from. The VPC/subnet facts a mount target description is built from are NOT held here:
//! they belong to the service that owns subnets and are resolved there ([`ec2_subnets`]).
//!
//! The record types here are the single source of every description this service
//! returns: `FileSystem::describe`, `MountTarget::describe` and `AccessPoint::describe`
//! build the modelled output shape, so a create and a later describe cannot disagree.
//!
//! The request-derived error MESSAGES are built here too ([`does_not_exist`],
//! [`file_system_already_exists_message`]), for the same reason: every operation that
//! resolves an id refuses with one sentence construction instead of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

/// The modelled `@pattern` constraints the request walk cannot compile, applied here
/// instead. Re-exported by name, so a handler reaches them beside the rest of this module
/// and the surface this module owns stays visible.
mod model_patterns;
pub use model_patterns::{
    constraint_refusal, root_directory_violations, tag_key_list_violations, tag_violations,
};

/// What a file system HOLDS: the POSIX tree a client that has mounted it reads and writes,
/// and the view an access point gives one.
mod file_system_data;
pub use file_system_data::*;

/// The NATIVE data plane: the NFSv4.1 server a mount target's own address answers on, and
/// the client programs a machine inside the VPC mounts it with.
mod nfs_data_plane;
pub use nfs_data_plane::*;

/// The network a mount target is placed in, as the service that owns subnets reports it.
/// Re-exported by name for the same reason as the module above: a handler reaches it beside
/// the rest of this module.
mod ec2_subnets;
pub use ec2_subnets::{
    assignable_ipv4, assignable_ipv6, ipv4_assignable, ipv6_assignable, resolve_subnet,
    SubnetPlacement,
};

use crate::ops::types::{
    BackupPolicy, CreateAccessPointOutput, CreateFileSystemOutput, CreateMountTargetOutput,
    CreateReplicationConfigurationOutput, Destination, FileSystemSize, LifecyclePolicy,
    PolicyNotFound, PosixUser, RootDirectory, Tag, UpdateFileSystemOutput,
    UpdateFileSystemProtectionOutput,
};

/// Values of the modelled `LifeCycleState` enum this slice produces
/// (`smithy_query(query="shape",shape="LifeCycleState")` -> creating | available |
/// updating | deleting | deleted | error).
pub const LIFE_CYCLE_CREATING: &str = "creating";
/// See [`LIFE_CYCLE_CREATING`].
pub const LIFE_CYCLE_AVAILABLE: &str = "available";
/// See [`LIFE_CYCLE_CREATING`]. The phase a file system is in while a change the
/// service applies in the background — a throughput change — is still settling, and
/// `UpdateFileSystem`'s `IncorrectFileSystemLifeCycleState` is "returned if the file
/// system's lifecycle state is not available", so a second change cannot start while
/// one is in flight.
pub const LIFE_CYCLE_UPDATING: &str = "updating";
/// See [`LIFE_CYCLE_CREATING`]. The phase a resource a delete was accepted for is in
/// until that deletion completes: `DeleteAccessPoint` documents that "after deletion is
/// complete, new clients can no longer connect to the access point", so the deletion is
/// not complete when the call returns; see [`DELETING_FOR`].
pub const LIFE_CYCLE_DELETING: &str = "deleting";
/// See [`LIFE_CYCLE_CREATING`]. The two terminal phases a mount target can be in that no
/// mutation of it is served from: its deletion has completed, or the service could not
/// bring it up. `ModifyMountTargetSecurityGroups` "requires that the network interface of
/// the mount target has been created and the lifecycle state of the mount target is not
/// deleted", which is its `IncorrectMountTargetState`.
pub const LIFE_CYCLE_DELETED: &str = "deleted";
/// See [`LIFE_CYCLE_DELETED`].
pub const LIFE_CYCLE_ERROR: &str = "error";

/// Values of the modelled `ReplicationStatus` enum this slice produces
/// (`smithy_query(query="shape",shape="ReplicationStatus")` -> ENABLED | ENABLING |
/// DELETING | ERROR | PAUSED | PAUSING).
pub const REPLICATION_STATUS_ENABLING: &str = "ENABLING";
/// See [`REPLICATION_STATUS_ENABLING`].
pub const REPLICATION_STATUS_ENABLED: &str = "ENABLED";

/// Values of the modelled `ReplicationOverwriteProtection` enum
/// (`smithy_query(query="shape",shape="ReplicationOverwriteProtection")` -> ENABLED |
/// DISABLED | REPLICATING). `FileSystemProtectionDescription$ReplicationOverwriteProtection`:
/// "ENABLED – The file system cannot be used as the destination file system in a
/// replication configuration. The file system is writeable. Replication overwrite
/// protection is ENABLED by default."
pub const PROTECTION_ENABLED: &str = "ENABLED";
/// "DISABLED – The file system can be used as the destination file system in a
/// replication configuration. The file system is read-only and can only be modified by
/// EFS replication." See [`PROTECTION_ENABLED`].
pub const PROTECTION_DISABLED: &str = "DISABLED";
/// "REPLICATING – The file system is being used as the destination file system in a
/// replication configuration." See [`PROTECTION_ENABLED`].
pub const PROTECTION_REPLICATING: &str = "REPLICATING";

/// Values of the modelled `Status` enum a backup policy carries
/// (`smithy_query(query="shape",shape="Status")` -> ENABLED | ENABLING | DISABLED |
/// DISABLING). `BackupPolicy$Status`: "ENABLED – EFS is automatically backing up the file
/// system."
pub const BACKUP_ENABLED: &str = "ENABLED";
/// "ENABLING – EFS is turning on automatic backups for the file system." See
/// [`BACKUP_ENABLED`].
pub const BACKUP_ENABLING: &str = "ENABLING";
/// "DISABLED – Automatic back ups are turned off for the file system." See
/// [`BACKUP_ENABLED`].
pub const BACKUP_DISABLED: &str = "DISABLED";
/// "DISABLING – EFS is turning off automatic backups for the file system." See
/// [`BACKUP_ENABLED`].
pub const BACKUP_DISABLING: &str = "DISABLING";

/// `CreateReplicationConfiguration`: "There can only be one destination file system in a
/// replication configuration", and its `Destinations` member: "Only one destination
/// configuration object is supported." The modelled list carries no length bound, so a
/// handler enforces the documented count itself.
pub const MAX_REPLICATION_DESTINATIONS: usize = 1;

/// `DescribeReplicationConfigurations$MaxResults`: "The default value is 100."
pub const DEFAULT_REPLICATION_PAGE_SIZE: usize = 100;

/// `PerformanceMode` value `generalPurpose`, the only one the Archive storage class is
/// available for.
pub const PERFORMANCE_MODE_GENERAL_PURPOSE: &str = "generalPurpose";

/// `CreateFileSystem$PerformanceMode`: "Default is generalPurpose."
pub const DEFAULT_PERFORMANCE_MODE: &str = PERFORMANCE_MODE_GENERAL_PURPOSE;
/// `CreateFileSystem$ThroughputMode`: "Default is bursting."
pub const DEFAULT_THROUGHPUT_MODE: &str = "bursting";
/// `ThroughputMode` value that requires `ProvisionedThroughputInMibps`.
pub const THROUGHPUT_MODE_PROVISIONED: &str = "provisioned";
/// `ThroughputMode` value `maxIO` is not supported with.
pub const THROUGHPUT_MODE_ELASTIC: &str = "elastic";
/// `PerformanceMode` value that is not supported on One Zone or Elastic file systems.
pub const PERFORMANCE_MODE_MAX_IO: &str = "maxIO";

/// `CreateFileSystem$ProvisionedThroughputInMibps`: "Valid values are 1-3414 MiBps,
/// with the upper limit depending on Region." The model carries only the lower bound
/// (`range {min: 1}`), so the documented upper one is enforced here.
pub const MAX_PROVISIONED_THROUGHPUT_MIBPS: f64 = 3414.0;

/// `CreateFileSystem$Encrypted`: "If you don't specify a KMS key, then the default KMS
/// key for Amazon EFS, /aws/elasticfilesystem, is used to protect the encrypted file
/// system."
pub const DEFAULT_EFS_KMS_ALIAS: &str = "alias/aws/elasticfilesystem";

/// The `IpAddressType` values of the modelled enum
/// (`smithy_query(query="shape",shape="IpAddressType")`).
pub const IP_ADDRESS_TYPE_IPV4_ONLY: &str = "IPV4_ONLY";
/// See [`IP_ADDRESS_TYPE_IPV4_ONLY`].
pub const IP_ADDRESS_TYPE_IPV6_ONLY: &str = "IPV6_ONLY";
/// See [`IP_ADDRESS_TYPE_IPV4_ONLY`].
pub const IP_ADDRESS_TYPE_DUAL_STACK: &str = "DUAL_STACK";

/// The region an unsigned request (one carrying no SigV4 credential scope) is
/// attributed to.
pub const DEFAULT_REGION: &str = "us-east-1";

/// Published EFS quota: "Tags per file system: 50" ("Amazon EFS quotas that you cannot
/// change", Amazon EFS User Guide), which is also AWS's general limit of "50 tags per
/// resource" ("Tagging AWS resources", AWS General Reference), so every resource this
/// service tags is bounded by it. The modelled `Tags` list carries no length bound, so a
/// handler enforces the quota itself before it walks a caller-supplied list.
pub const MAX_TAGS_PER_RESOURCE: usize = 50;

/// Published in `CreateAccessPoint`'s own documentation: "A file system can have a
/// maximum of 10,000 access points unless you request an increase." It is also what
/// bounds this store: a file system holds at most this many access points and the Region
/// at most [`MAX_FILE_SYSTEMS_PER_REGION`] file systems, so a repeated create cannot grow
/// the process without limit; `AccessPointLimitExceeded` is the modelled answer past it.
pub const MAX_ACCESS_POINTS_PER_FILE_SYSTEM: usize = 10_000;

/// `DescribeAccessPoints$MaxResults`: "The default value is 100."
pub const DEFAULT_ACCESS_POINT_PAGE_SIZE: usize = 100;

/// `ListTagsForResource$MaxResults`: "(Optional) Specifies the maximum number of tag
/// objects to return in the response. The default value is 100."
pub const DEFAULT_TAG_PAGE_SIZE: usize = 100;

/// The root directory an access point exposes when the request names none: the file
/// system root. `RootDirectory$Path` "specifies the path on the EFS file system to expose
/// as the root directory to NFS clients using the access point", and its modelled pattern
/// (`^(\/|…)$`) admits exactly this value for the whole file system.
pub const ROOT_DIRECTORY_DEFAULT_PATH: &str = "/";

/// Published EFS quota: "File systems per account, per Region: 1,000" (same page). The
/// store is bounded by it, so a repeated create cannot grow this process without limit;
/// `FileSystemLimitExceeded` is the modelled answer past it.
pub const MAX_FILE_SYSTEMS_PER_REGION: usize = 1000;

/// Published EFS quota: "Mount targets per file system, per Availability Zone: 1" and
/// "Availability Zones per file system: 1 for One Zone, all for Regional" ("Amazon EFS
/// quotas", Amazon EFS User Guide) — so a file system holds at most one mount target per
/// zone this emulator presents, and the store as a whole is bounded by that times
/// [`MAX_FILE_SYSTEMS_PER_REGION`]. The ceiling is stated and checked here too, rather
/// than left implicit, and `NetworkInterfaceLimitExceeded` is the modelled answer past
/// it: each mount target holds one elastic network interface.
pub const MAX_MOUNT_TARGETS: usize = MAX_FILE_SYSTEMS_PER_REGION * AZ_SUFFIXES.len();

/// `DescribeFileSystems$MaxItems`: "This number is automatically set to 100."
pub const DEFAULT_FILE_SYSTEM_PAGE_SIZE: usize = 100;
/// `DescribeMountTargets$MaxItems`: "Currently, this number is automatically set to 10."
pub const DEFAULT_MOUNT_TARGET_PAGE_SIZE: usize = 10;
/// The page every paginated describe in this service "paginate[s] at 100 per page" at
/// (`DescribeFileSystems$MaxItems`, `DescribeMountTargets$MaxItems`,
/// `DescribeTags$MaxItems`), so a larger `MaxItems` is clamped rather than letting one
/// request walk the whole store.
pub const MAX_PAGE_SIZE: usize = 100;

/// How long a resource this service creates stays in `creating`, and a file system a
/// throughput change stays in `updating`, before the clock owes it `available`. AWS
/// publishes no duration for either transition, so this span is the
/// emulator's own choice inside the band the project fixes for a clock-owed
/// transition (250-750 ms). It is never zero, so a caller that acts immediately after
/// a create still observes `creating` and the state errors that go with it; the due
/// instant is stored on the record and materialised on the next call, never slept for.
pub const CREATING_FOR: Duration = Duration::from_millis(500);

/// How long a resource a delete has been accepted for stays in `deleting` before the
/// clock owes its removal. AWS publishes no duration for the transition either, so this
/// span is the emulator's own choice inside the same band (250-750 ms) and is never
/// zero: a caller that acts immediately after a delete still observes the record in
/// `deleting`, which is what lets every racing delete of one live resource be accepted
/// and converge on a single deletion. The due instant is stored on the record and
/// materialised on the next call, never slept for.
pub const DELETING_FOR: Duration = Duration::from_millis(500);

/// `UpdateFileSystem`'s `TooManyRequests` (HTTP 429): "Returned if you don't wait at
/// least 24 hours before either changing the throughput mode, or decreasing the
/// Provisioned Throughput value." The duration is the one that error documents, so it
/// is kept as published rather than chosen by this emulator.
pub const THROUGHPUT_CHANGE_COOLDOWN: Duration = Duration::from_secs(24 * 60 * 60);

/// Availability Zone name suffixes. An Availability Zone name is the Region code
/// followed by a letter identifier ("Regions and Zones", Amazon EC2 User Guide); every
/// commercial Region publishes at least three, so this emulator models six per Region.
pub const AZ_SUFFIXES: [char; 6] = ['a', 'b', 'c', 'd', 'e', 'f'];

/// A throughput change an `UpdateFileSystem` call has ACCEPTED and the clock has not
/// applied yet.
///
/// `UpdateFileSystem` answers HTTP 202, an acceptance rather than a completion: the file
/// system moves to the `updating` lifecycle phase and goes on reporting the throughput it
/// currently has until the transition finishes, so the requested values wait here instead
/// of on the reported members. See
/// [`ComAmazonawsEfsMagnolioapiserviceV20150201State::materialize_due_transitions`], which
/// applies them when [`CREATING_FOR`] has elapsed.
#[derive(Debug, Clone)]
pub struct PendingThroughput {
    /// The `ThroughputMode` the file system will carry once the change is applied.
    pub throughput_mode: String,
    /// The `ProvisionedThroughputInMibps` it will carry then — `None` for a mode the
    /// member is not valid for.
    pub provisioned_throughput_in_mibps: Option<f64>,
}

/// One file system's backup policy, as a create or a `PutBackupPolicy` last set it.
///
/// A backup policy is a resource a file system CARRIES rather than a status every file
/// system has: a file system none was ever set on holds no record at all, which is what
/// the backup-policy read refuses with `PolicyNotFound`. Two of the four `Status` values
/// are transient — "EFS is turning on automatic backups for the file system" and "EFS is
/// turning off automatic backups" — so the phase a set is in and the instant the clock
/// owes it its settled status live together here, the same way a file system's own
/// `creating`/`updating` phase and its [`FileSystem::available_at`] do.
#[derive(Debug, Clone)]
pub struct BackupPolicyRecord {
    /// One of [`BACKUP_ENABLED`], [`BACKUP_ENABLING`], [`BACKUP_DISABLED`] and
    /// [`BACKUP_DISABLING`].
    pub status: String,
    /// When the clock owes a transient status the settled one it converges on; see
    /// [`CREATING_FOR`].
    pub settled_at: SystemTime,
}

impl BackupPolicyRecord {
    /// The policy a request for `status` leaves on a file system currently holding
    /// `current`.
    ///
    /// Turning automatic backups on or off is a change EFS applies in the background, so
    /// a request that CHANGES the policy is accepted into the transient phase
    /// ([`transient_backup_status`]) and the settled status is owed [`CREATING_FOR`]
    /// later; a request for the status the policy already carries changes nothing and
    /// settles at once, so a replayed request cannot push a settled policy back into a
    /// transient phase.
    pub fn requested(current: Option<&Self>, status: &str, now: SystemTime) -> Self {
        let settled = settled_backup_status(status);
        if current.is_some_and(|held| held.status == settled) {
            return Self {
                status: settled.to_string(),
                settled_at: now,
            };
        }
        Self {
            status: transient_backup_status(settled).to_string(),
            settled_at: now + CREATING_FOR,
        }
    }

    /// This policy as the modelled `BackupPolicy`.
    pub fn describe(&self) -> BackupPolicy {
        BackupPolicy {
            status: self.status.clone(),
        }
    }

    /// Apply the settled status the clock owes this policy, if it is due.
    fn settle(&mut self, now: SystemTime) {
        if self.settled_at <= now {
            self.status = settled_backup_status(&self.status).to_string();
        }
    }
}

/// The settled `Status` a backup-policy status converges on: [`BACKUP_ENABLING`] settles
/// at [`BACKUP_ENABLED`] and [`BACKUP_DISABLING`] at [`BACKUP_DISABLED`], and a settled
/// status is its own. Stated once, so the status a set asks for, the status it reports
/// while it is in flight and the status a later read converges on cannot disagree.
pub fn settled_backup_status(status: &str) -> &'static str {
    match status {
        BACKUP_ENABLED | BACKUP_ENABLING => BACKUP_ENABLED,
        BACKUP_DISABLED | BACKUP_DISABLING => BACKUP_DISABLED,
        // The modelled `Status` enum declares exactly those four values and the boundary
        // refuses anything outside the closure, so no other value reaches here; one that
        // somehow did is read as automatic backups being OFF rather than on.
        _ => BACKUP_DISABLED,
    }
}

/// The transient `Status` EFS reports while it moves a backup policy to the settled
/// status `settled`; see [`settled_backup_status`].
pub fn transient_backup_status(settled: &str) -> &'static str {
    if settled == BACKUP_ENABLED {
        BACKUP_ENABLING
    } else {
        BACKUP_DISABLING
    }
}

/// One stored EFS file system. `NumberOfMountTargets` is not a field: it is the length
/// of [`Self::mount_target_ids`], so the count cannot drift from the mount targets that
/// back it.
#[derive(Debug, Clone)]
pub struct FileSystem {
    /// Creation order, which fixes the order `DescribeFileSystems` pages in.
    pub ordinal: u64,
    pub file_system_id: String,
    pub file_system_arn: String,
    pub owner_id: String,
    pub creation_token: String,
    pub creation_time: SystemTime,
    /// When the clock owes this file system `available` again, whether it is `creating`
    /// or `updating`; see [`CREATING_FOR`].
    pub available_at: SystemTime,
    pub life_cycle_state: String,
    pub name: Option<String>,
    pub performance_mode: String,
    pub throughput_mode: String,
    /// When a throughput change the 24-hour restriction covers — a throughput-mode
    /// change, or a decrease of provisioned throughput — was last applied to this file
    /// system, and `None` while none has been. See [`THROUGHPUT_CHANGE_COOLDOWN`].
    pub last_restricted_throughput_change: Option<SystemTime>,
    pub provisioned_throughput_in_mibps: Option<f64>,
    /// The throughput change an accepted `UpdateFileSystem` has not applied yet, and
    /// `None` when none is outstanding. While one is held the file system reports its
    /// CURRENT throughput and the `updating` phase; see [`PendingThroughput`].
    pub pending_throughput: Option<PendingThroughput>,
    /// Whether this file system is encrypted. `FileSystemDescription$Encrypted` is "A
    /// Boolean value that, if true, indicates that the file system is encrypted" — a fact
    /// every file system has, so the description reports it either way rather than leaving
    /// the member out of an unencrypted one's.
    pub encrypted: bool,
    pub kms_key_id: Option<String>,
    pub availability_zone_name: Option<String>,
    pub availability_zone_id: Option<String>,
    /// This file system's backup policy, and `None` while none has ever been set on it —
    /// which is what the backup-policy read refuses with `PolicyNotFound`. A create that
    /// asks for automatic backups (`CreateFileSystem$Backup`) sets one; see
    /// [`BackupPolicyRecord`].
    pub backup_policy: Option<BackupPolicyRecord>,
    /// This file system's `FileSystemPolicy`, as `PutFileSystemPolicy` last stored it,
    /// and `None` while none has been stored — which is what the policy read refuses with
    /// `PolicyNotFound`. "EFS file system policies have a 20,000 character limit" and a
    /// file system carries ONE policy, so it lives on the record and goes away with it.
    pub file_system_policy: Option<String>,
    /// The last known metered size, in bytes, and when it was metered — `None` while no
    /// metering has happened, which is what leaves `SizeInBytes.Timestamp` ("the time at
    /// which the size of data, returned in the Value field, was determined") out of the
    /// description. A metering measures the data the file system holds
    /// ([`settle_metered_sizes`]), so a file system a client has written to carries those
    /// bytes and one nothing has written to carries none.
    pub size_in_bytes: i64,
    pub size_measured_at: Option<SystemTime>,
    pub tags: Vec<Tag>,
    pub mount_target_ids: Vec<String>,
    /// This file system's replication overwrite protection: one of
    /// [`PROTECTION_ENABLED`], [`PROTECTION_DISABLED`] or [`PROTECTION_REPLICATING`].
    /// "Replication overwrite protection is ENABLED by default."
    pub replication_overwrite_protection: String,
    /// This file system's `LifecycleConfiguration`, as PutLifecycleConfiguration last
    /// stored it. "Each Amazon EFS file system supports one lifecycle configuration,
    /// which applies to all files in the file system", so it lives on the file-system
    /// record and goes away with it; empty means the file system has none, which
    /// DescribeLifecycleConfiguration reports as "an empty array in the response".
    pub lifecycle_policies: Vec<LifecyclePolicy>,
}

impl FileSystem {
    /// The Region this file system lives in: the one its ARN was minted for, which is the
    /// Region the creating request was signed for (`CreateFileSystem`) or the destination
    /// Region a replication configuration created it in. EFS is a regional service, so this
    /// is the only Region whose requests see or name the file system.
    pub fn region(&self) -> Option<&str> {
        arn_region(&self.file_system_arn)
    }

    /// Whether a request signed for `region` can see or name this file system.
    pub fn is_in_region(&self, region: &str) -> bool {
        self.region() == Some(region)
    }

    /// This record as the modelled `FileSystemDescription`.
    pub fn describe(&self) -> CreateFileSystemOutput {
        CreateFileSystemOutput {
            owner_id: self.owner_id.clone(),
            creation_token: self.creation_token.clone(),
            file_system_id: self.file_system_id.clone(),
            file_system_arn: Some(self.file_system_arn.clone()),
            creation_time: epoch_seconds(self.creation_time),
            life_cycle_state: self.life_cycle_state.clone(),
            name: self.name.clone(),
            number_of_mount_targets: i32::try_from(self.mount_target_ids.len())
                .unwrap_or(i32::MAX),
            // "The latest known metered size (in bytes) of data stored in the file
            // system, in its Value field, and the time at which that size was determined
            // in its Timestamp field": every per-storage-class member is reported — a
            // class holding nothing reports zero rather than being left out — and
            // `Timestamp` only once a metering time exists on the record.
            size_in_bytes: FileSystemSize {
                value: self.size_in_bytes,
                timestamp: self.size_measured_at.map(epoch_seconds),
                value_in_ia: Some(0),
                value_in_standard: Some(self.size_in_bytes),
                value_in_archive: Some(0),
            },
            performance_mode: self.performance_mode.clone(),
            encrypted: Some(self.encrypted),
            kms_key_id: self.kms_key_id.clone(),
            throughput_mode: Some(self.throughput_mode.clone()),
            provisioned_throughput_in_mibps: self.provisioned_throughput_in_mibps,
            availability_zone_name: self.availability_zone_name.clone(),
            availability_zone_id: self.availability_zone_id.clone(),
            tags: self.tags.clone(),
            // "Describes the protection on a file system" — every file system carries a
            // replication overwrite protection status, so the member is always reported.
            file_system_protection: Some(UpdateFileSystemProtectionOutput {
                replication_overwrite_protection: Some(
                    self.replication_overwrite_protection.clone(),
                ),
            }),
        }
    }

    /// This record as the modelled `FileSystemDescription`, in the per-operation shape
    /// `UpdateFileSystem` answers with.
    ///
    /// The model binds `CreateFileSystem`, `DescribeFileSystems` and `UpdateFileSystem`
    /// to the SAME `FileSystemDescription` output shape, but the generated types are
    /// per operation, so this is a projection of [`Self::describe`] rather than a second
    /// description: the two can never disagree.
    pub fn describe_update(&self) -> UpdateFileSystemOutput {
        let described = self.describe();
        UpdateFileSystemOutput {
            owner_id: described.owner_id,
            creation_token: described.creation_token,
            file_system_id: described.file_system_id,
            file_system_arn: described.file_system_arn,
            creation_time: described.creation_time,
            life_cycle_state: described.life_cycle_state,
            name: described.name,
            number_of_mount_targets: described.number_of_mount_targets,
            size_in_bytes: described.size_in_bytes,
            performance_mode: described.performance_mode,
            encrypted: described.encrypted,
            kms_key_id: described.kms_key_id,
            throughput_mode: described.throughput_mode,
            provisioned_throughput_in_mibps: described.provisioned_throughput_in_mibps,
            availability_zone_name: described.availability_zone_name,
            availability_zone_id: described.availability_zone_id,
            tags: described.tags,
            file_system_protection: described.file_system_protection,
        }
    }

    /// Apply the throughput change the clock owes this file system, if it carries one.
    ///
    /// Called where the `updating` -> `available` transition is materialised, so the
    /// requested throughput becomes the file system's OWN configuration at exactly the
    /// instant the transition completes — never before, which is what makes the 202 an
    /// acceptance rather than a completion.
    fn settle_throughput_change(&mut self) {
        if let Some(pending) = self.pending_throughput.take() {
            self.throughput_mode = pending.throughput_mode;
            self.provisioned_throughput_in_mibps = pending.provisioned_throughput_in_mibps;
        }
    }
}

/// One destination of a stored replication configuration. "There can only be one
/// destination file system in a replication configuration", so a configuration holds at
/// most [`MAX_REPLICATION_DESTINATIONS`] of these.
#[derive(Debug, Clone)]
pub struct ReplicationDestination {
    pub file_system_id: String,
    pub region: String,
    pub owner_id: String,
    /// The IAM role Amazon EFS performs replication under on a cross-account
    /// destination, when the request named one.
    pub role_arn: Option<String>,
    /// One of [`REPLICATION_STATUS_ENABLING`] / [`REPLICATION_STATUS_ENABLED`].
    pub status: String,
    /// When the clock owes this destination [`REPLICATION_STATUS_ENABLED`]; see
    /// [`CREATING_FOR`].
    pub enabled_at: SystemTime,
}

impl ReplicationDestination {
    /// This record as the modelled `Destination`.
    pub fn describe(&self) -> Destination {
        Destination {
            status: self.status.clone(),
            file_system_id: self.file_system_id.clone(),
            region: self.region.clone(),
            // `Destination$LastReplicatedTimestamp` is the time of the last successful
            // sync: this emulator moves no file data between file systems, so there is
            // no such instant and the member stays absent rather than carrying a time
            // nothing happened at.
            last_replicated_timestamp: None,
            owner_id: Some(self.owner_id.clone()),
            status_message: None,
            role_arn: self.role_arn.clone(),
        }
    }
}

/// One stored EFS replication configuration.
#[derive(Debug, Clone)]
pub struct ReplicationConfiguration {
    /// Creation order, which fixes the order `DescribeReplicationConfigurations` pages
    /// in.
    pub ordinal: u64,
    pub source_file_system_id: String,
    pub source_file_system_arn: String,
    pub original_source_file_system_arn: String,
    pub source_file_system_region: String,
    pub source_file_system_owner_id: String,
    pub creation_time: SystemTime,
    pub destinations: Vec<ReplicationDestination>,
}

impl ReplicationConfiguration {
    /// This record as the modelled `ReplicationConfigurationDescription`.
    pub fn describe(&self) -> CreateReplicationConfigurationOutput {
        CreateReplicationConfigurationOutput {
            source_file_system_id: self.source_file_system_id.clone(),
            source_file_system_region: self.source_file_system_region.clone(),
            source_file_system_arn: self.source_file_system_arn.clone(),
            original_source_file_system_arn: self.original_source_file_system_arn.clone(),
            creation_time: epoch_seconds(self.creation_time),
            destinations: self
                .destinations
                .iter()
                .map(ReplicationDestination::describe)
                .collect(),
            source_file_system_owner_id: Some(self.source_file_system_owner_id.clone()),
        }
    }

    /// Whether `file_system_id` takes part in this configuration, as its source or as
    /// its destination.
    pub fn holds(&self, file_system_id: &str) -> bool {
        self.source_file_system_id == file_system_id
            || self
                .destinations
                .iter()
                .any(|destination| destination.file_system_id == file_system_id)
    }

    /// Whether a request signed for `region` sees this configuration: a replication
    /// configuration joins a file system of one Region to a file system that may be in
    /// another, and each side's Region reports it ("You can view the replication
    /// configuration from either the source or destination Region"), while a Region
    /// holding neither side does not.
    pub fn is_seen_in(&self, region: &str) -> bool {
        self.source_file_system_region == region
            || self
                .destinations
                .iter()
                .any(|destination| destination.region == region)
    }
}

/// One stored EFS mount target.
#[derive(Debug, Clone)]
pub struct MountTarget {
    /// Creation order, which fixes the order `DescribeMountTargets` pages in.
    pub ordinal: u64,
    pub mount_target_id: String,
    pub file_system_id: String,
    pub subnet_id: String,
    pub owner_id: String,
    pub life_cycle_state: String,
    /// When the clock owes this mount target `available`; see [`CREATING_FOR`].
    pub available_at: SystemTime,
    pub ip_address: Option<String>,
    pub ipv6_address: Option<String>,
    pub network_interface_id: String,
    pub availability_zone_id: String,
    pub availability_zone_name: String,
    pub vpc_id: String,
    pub security_groups: Vec<String>,
}

impl MountTarget {
    /// Whether a request signed for `region` can see or name this mount target. A mount
    /// target is placed in a subnet of its file system's Region, so the Availability Zone
    /// it reports is a zone of that Region — the fact that places it without a second
    /// lookup.
    pub fn is_in_region(&self, region: &str) -> bool {
        split_availability_zone_name(&self.availability_zone_name)
            .is_some_and(|(zone_region, _)| zone_region == region)
    }

    /// This record as the modelled `MountTargetDescription`.
    pub fn describe(&self) -> CreateMountTargetOutput {
        CreateMountTargetOutput {
            owner_id: Some(self.owner_id.clone()),
            mount_target_id: self.mount_target_id.clone(),
            file_system_id: self.file_system_id.clone(),
            subnet_id: self.subnet_id.clone(),
            life_cycle_state: self.life_cycle_state.clone(),
            ip_address: self.ip_address.clone(),
            ipv6_address: self.ipv6_address.clone(),
            network_interface_id: Some(self.network_interface_id.clone()),
            availability_zone_id: Some(self.availability_zone_id.clone()),
            availability_zone_name: Some(self.availability_zone_name.clone()),
            vpc_id: Some(self.vpc_id.clone()),
        }
    }
}

/// One stored EFS access point: "an application-specific view into an EFS file system".
#[derive(Debug, Clone)]
pub struct AccessPoint {
    /// Creation order, which fixes the order `DescribeAccessPoints` pages in.
    pub ordinal: u64,
    pub access_point_id: String,
    pub access_point_arn: String,
    pub file_system_id: String,
    pub owner_id: String,
    /// "The opaque string specified in the request to ensure idempotent creation."
    pub client_token: String,
    /// "The name of the access point. This is the value of the Name tag."
    pub name: Option<String>,
    pub life_cycle_state: String,
    /// When the clock owes this access point `available`; see [`CREATING_FOR`].
    pub available_at: SystemTime,
    /// When the clock owes this access point's removal, once a delete has been accepted
    /// for it; `None` while no delete has been. See [`DELETING_FOR`].
    pub deleted_at: Option<SystemTime>,
    pub posix_user: Option<PosixUser>,
    pub root_directory: RootDirectory,
    pub tags: Vec<Tag>,
}

/// The POSIX identity an access point is created with, as every read of it reports it: the
/// identity the request named, exactly as it named it.
///
/// `PosixUser$SecondaryGids` is OPTIONAL and carries no `@default` ("Secondary POSIX group
/// IDs used for all file system operations using this access point",
/// `smithy_query(query="shape",shape="PosixUser")`), so an identity the request named no
/// secondary group for holds NO secondary-group list at all, and restJson1 leaves an unset
/// member out of the body rather than emitting an empty array for it; a request that named
/// the list is reported with the list it named. A request that named no `PosixUser` at all
/// named no identity, which is a different answer and stays absent too.
pub fn posix_identity(requested: Option<PosixUser>) -> Option<PosixUser> {
    requested
}

impl AccessPoint {
    /// Whether a request signed for `region` can see or name this access point: the
    /// Region its ARN was minted for, which is its file system's.
    pub fn is_in_region(&self, region: &str) -> bool {
        arn_region(&self.access_point_arn) == Some(region)
    }

    /// This record as the modelled `AccessPointDescription`.
    pub fn describe(&self) -> CreateAccessPointOutput {        CreateAccessPointOutput {
            client_token: Some(self.client_token.clone()),
            name: self.name.clone(),
            tags: Some(self.tags.clone()),
            access_point_id: Some(self.access_point_id.clone()),
            access_point_arn: Some(self.access_point_arn.clone()),
            file_system_id: Some(self.file_system_id.clone()),
            posix_user: self.posix_user.clone(),
            root_directory: Some(self.root_directory.clone()),
            owner_id: Some(self.owner_id.clone()),
            life_cycle_state: Some(self.life_cycle_state.clone()),
        }
    }
}

/// The SplitMix64 increment, the step the id counter advances by.
const SPLITMIX64_STEP: u64 = 0x9E37_79B9_7F4A_7C15;

/// How many lowercase hex digits the body of a MINTED resource id carries.
///
/// AWS mints the ids this service hands out — `fs-`, `fsmt-`, `fsap-`, and the `eni-` id of
/// the network interface a mount target is reported on — with 17 hex digits, and the
/// services that consume them pin that width: Lambda admits an EFS access point as a
/// function's file system only as `…:access-point/fsap-[a-f0-9]{17}`
/// (`smithy_query(query="shape",shape="FileSystemConfig",model_path="services/service-com-amazonaws-lambda-awsgirapiservice/smithy-model/com-amazonaws-lambda-awsgirapiservice.json")`).
/// Every id pattern in this service's own model admits 8 to 40 digits, so a 17-digit body
/// satisfies this service and every consumer of what it mints.
const MINTED_ID_HEX: usize = 17;

/// The salt the digits beyond the first 16 of a minted id are finalised from, so they do
/// not read as a constant tail every id shares. A fixed salt rather than a draw from the id
/// counter.
const MINTED_ID_SALT: u64 = 0x1D5A_1701_0000_0001;

/// [`MINTED_ID_HEX`] lowercase hex digits derived from `seed`.
///
/// The leading digits are [`hex_of`], a bijection on 64 bits, so two distinct seeds never
/// produce the same id however many digits follow; the rest come from the finalisation of
/// the salted seed.
fn minted_hex_of(seed: u64) -> String {
    let mut digits = hex_of(seed);
    digits.push_str(&hex_of(seed ^ MINTED_ID_SALT));
    digits.truncate(MINTED_ID_HEX);
    digits
}

/// 16 lowercase hex digits from one SplitMix64 finalisation of `seed`. A bijection, so
/// two distinct seeds never produce the same digits.
fn hex_of(seed: u64) -> String {
    let mut z = seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    format!("{z:016x}")
}

/// Per-service state for com-amazonaws-efs-magnolioapiservice-v20150201. A handler
/// reaches it through [`service_state`].
#[derive(Debug, Default)]
pub struct ComAmazonawsEfsMagnolioapiserviceV20150201State {
    /// Keyed by `fs-…` id.
    pub file_systems: BTreeMap<String, FileSystem>,
    /// `(Region, CreationToken)` -> `fs-…` id; backs CreateFileSystem's idempotency rule.
    /// A token is unique within ONE Region ([`token_key`]): the same token creates one file
    /// system in each Region, as every other regional EFS fact is per Region.
    pub creation_tokens: BTreeMap<(String, String), String>,
    /// Keyed by `fsmt-…` id.
    pub mount_targets: BTreeMap<String, MountTarget>,
    /// Keyed by `fsap-…` id.
    pub access_points: BTreeMap<String, AccessPoint>,
    /// `(Region, ClientToken)` -> `fsap-…` id; backs CreateAccessPoint's idempotency rule,
    /// per Region like [`Self::creation_tokens`].
    pub access_point_tokens: BTreeMap<(String, String), String>,
    /// Keyed by the SOURCE `fs-…` id — the resource a replication configuration is
    /// addressed by, and the key its uniqueness rule is stated over: "A file system can
    /// be part of only one replication configuration."
    pub replications: BTreeMap<String, ReplicationConfiguration>,
    /// `fs-…` id -> the FILES that file system holds, for the clients that have mounted it
    /// (see [`file_system_data`]). An entry is minted by the first mount and dropped with
    /// the file system, so this map is bounded by [`Self::file_systems`].
    file_system_data: BTreeMap<String, MountedFileSystem>,
    /// Drives [`Self::mint_hex`]; see there for why it is not a plain counter.
    next_id_seed: u64,
    /// Drives [`Self::next_ordinal`].
    next_ordinal: u64,
}

impl ComAmazonawsEfsMagnolioapiserviceV20150201State {
    /// [`MINTED_ID_HEX`] lowercase hex digits for the body of a minted id, the width AWS
    /// mints these ids in — so `fs-`/`fsmt-`/`fsap-` ids match their modelled
    /// `^(fs|fsmt|fsap)-[0-9a-f]{8,40}$` patterns and their length bounds here, and the
    /// ids and ARNs built from them also satisfy the narrower patterns the services that
    /// consume them model.
    ///
    /// The digits come from SplitMix64 over a stored counter rather than from the
    /// counter itself: the step is a bijection, so two resources never collide, while
    /// the ids do not read as consecutive integers a client could guess the next of.
    pub fn mint_hex(&mut self) -> String {
        self.next_id_seed = self.next_id_seed.wrapping_add(SPLITMIX64_STEP);
        minted_hex_of(self.next_id_seed)
    }

    /// The next creation ordinal, which fixes list and pagination order.
    pub fn next_ordinal(&mut self) -> u64 {
        self.next_ordinal = self.next_ordinal.wrapping_add(1);
        self.next_ordinal
    }

    /// Materialise every lifecycle transition the clock has already made due: a
    /// resource whose `creating` span has elapsed becomes `available`, as does a file
    /// system whose `updating` span has, and a resource whose accepted deletion's
    /// `deleting` span has elapsed is gone. Owed at the same instant whether or not
    /// anybody called, so a reporting operation may apply it.
    pub fn materialize_due_transitions(&mut self, now: SystemTime) {
        for file_system in self.file_systems.values_mut() {
            // A backup policy EFS is turning on or off settles at the status the clock
            // owes it, which is owed independently of the file system's own phase.
            if let Some(backup_policy) = file_system.backup_policy.as_mut() {
                backup_policy.settle(now);
            }
            if (file_system.life_cycle_state == LIFE_CYCLE_CREATING
                || file_system.life_cycle_state == LIFE_CYCLE_UPDATING)
                && file_system.available_at <= now
            {
                // The throughput change an `updating` file system was accepted for is
                // applied by the completion of that transition, not by the call that
                // started it.
                file_system.settle_throughput_change();
                file_system.life_cycle_state = LIFE_CYCLE_AVAILABLE.to_string();
            }
        }
        for mount_target in self.mount_targets.values_mut() {
            if mount_target.life_cycle_state == LIFE_CYCLE_CREATING
                && mount_target.available_at <= now
            {
                mount_target.life_cycle_state = LIFE_CYCLE_AVAILABLE.to_string();
            }
        }
        for access_point in self.access_points.values_mut() {
            if access_point.life_cycle_state == LIFE_CYCLE_CREATING
                && access_point.available_at <= now
            {
                access_point.life_cycle_state = LIFE_CYCLE_AVAILABLE.to_string();
            }
        }
        // An accepted deletion whose `deleting` span has elapsed is complete: the record
        // goes, so the id is "not found" to every later read and delete, and the
        // `ClientToken` it was created with is free to mint an access point again.
        let completed: Vec<String> = self
            .access_points
            .values()
            .filter(|access_point| access_point.deleted_at.is_some_and(|due| due <= now))
            .map(|access_point| access_point.access_point_id.clone())
            .collect();
        for access_point_id in completed {
            if let Some(removed) = self.access_points.remove(&access_point_id) {
                let key = token_key(
                    arn_region(&removed.access_point_arn).unwrap_or_default(),
                    &removed.client_token,
                );
                if self.access_point_tokens.get(&key) == Some(&removed.access_point_id) {
                    self.access_point_tokens.remove(&key);
                }
            }
        }
        for replication in self.replications.values_mut() {
            for destination in &mut replication.destinations {
                if destination.status == REPLICATION_STATUS_ENABLING
                    && destination.enabled_at <= now
                {
                    destination.status = REPLICATION_STATUS_ENABLED.to_string();
                }
            }
        }
    }

    /// The stored file system `file_system_id` names IN `region`, or `None` when the
    /// account holds no file system of that id there — a file system of another Region is
    /// as absent to this request as an id no file system ever carried, so the caller answers
    /// it with the same `FileSystemNotFound`.
    pub fn file_system_in_region(&self, region: &str, file_system_id: &str) -> Option<&FileSystem> {
        self.file_systems
            .get(file_system_id)
            .filter(|file_system| file_system.is_in_region(region))
    }

    /// See [`Self::file_system_in_region`], for a write.
    pub fn file_system_in_region_mut(
        &mut self,
        region: &str,
        file_system_id: &str,
    ) -> Option<&mut FileSystem> {
        self.file_systems
            .get_mut(file_system_id)
            .filter(|file_system| file_system.is_in_region(region))
    }

    /// Whether the account holds a file system of `file_system_id` in `region`.
    pub fn holds_file_system_in_region(&self, region: &str, file_system_id: &str) -> bool {
        self.file_system_in_region(region, file_system_id).is_some()
    }

    /// How many file systems the account holds in `region` — what the published quota
    /// ("File systems per account, per Region: 1,000") counts.
    pub fn file_system_count_in_region(&self, region: &str) -> usize {
        self.file_systems
            .values()
            .filter(|file_system| file_system.is_in_region(region))
            .count()
    }

    /// The stored mount target `mount_target_id` names IN `region`, or `None`.
    pub fn mount_target_in_region(&self, region: &str, mount_target_id: &str) -> Option<&MountTarget> {
        self.mount_targets
            .get(mount_target_id)
            .filter(|mount_target| mount_target.is_in_region(region))
    }

    /// See [`Self::mount_target_in_region`], for a write.
    pub fn mount_target_in_region_mut(
        &mut self,
        region: &str,
        mount_target_id: &str,
    ) -> Option<&mut MountTarget> {
        self.mount_targets
            .get_mut(mount_target_id)
            .filter(|mount_target| mount_target.is_in_region(region))
    }

    /// The stored access point `access_point_id` names IN `region`, or `None`.
    pub fn access_point_in_region(&self, region: &str, access_point_id: &str) -> Option<&AccessPoint> {
        self.access_points
            .get(access_point_id)
            .filter(|access_point| access_point.is_in_region(region))
    }

    /// See [`Self::access_point_in_region`], for a write.
    pub fn access_point_in_region_mut(
        &mut self,
        region: &str,
        access_point_id: &str,
    ) -> Option<&mut AccessPoint> {
        self.access_points
            .get_mut(access_point_id)
            .filter(|access_point| access_point.is_in_region(region))
    }

    /// The replication configuration `file_system_id` takes part in, as its source or as
    /// its destination. "A file system can be part of only one replication
    /// configuration", so there is at most one.
    pub fn replication_of(&self, file_system_id: &str) -> Option<&ReplicationConfiguration> {
        self.replications
            .values()
            .find(|replication| replication.holds(file_system_id))
    }

    /// The stored replication configurations, in creation order — the order
    /// `DescribeReplicationConfigurations` pages in.
    pub fn replications_in_order(&self) -> Vec<&ReplicationConfiguration> {
        let mut replications: Vec<&ReplicationConfiguration> =
            self.replications.values().collect();
        replications.sort_by_key(|replication| replication.ordinal);
        replications
    }

    /// Whether any mount target in `subnet_id` already holds `address`.
    pub fn ipv4_in_use(&self, subnet_id: &str, address: &str) -> bool {
        self.mount_targets.values().any(|mount_target| {
            mount_target.subnet_id == subnet_id
                && mount_target.ip_address.as_deref() == Some(address)
        })
    }

    /// Whether any mount target in `subnet_id` already holds `address`.
    pub fn ipv6_in_use(&self, subnet_id: &str, address: &str) -> bool {
        self.mount_targets.values().any(|mount_target| {
            mount_target.subnet_id == subnet_id
                && mount_target.ipv6_address.as_deref() == Some(address)
        })
    }

    /// How many mount targets this store holds in `subnet_id` — the count alone, which is
    /// what bounds the search [`Self::free_ipv4`] runs.
    fn mount_target_count_in(&self, subnet_id: &str) -> u32 {
        u32::try_from(
            self.mount_targets
                .values()
                .filter(|mount_target| mount_target.subnet_id == subnet_id)
                .count(),
        )
        .unwrap_or(u32::MAX)
    }

    /// The lowest address of `subnet`'s own IPv4 block that no mount target holds, as EFS
    /// "assigns a free address in the subnet (in the same way that the Amazon EC2
    /// CreateNetworkInterface call does when a request does not specify a primary private
    /// IP address)". The block is the one EC2 reports for that subnet
    /// ([`resolve_subnet`]), so the address is one the instances in the subnet can reach.
    ///
    /// `None` when the subnet reports no IPv4 block, or when it has no free address left.
    ///
    /// Bounded by what this store holds: with `n` mount targets in the subnet, one of the
    /// first `n + 1` assignable addresses is free, so the search is never longer than that.
    pub fn free_ipv4(&self, subnet: &SubnetPlacement) -> Option<String> {
        let cidr_block = subnet.cidr_block.as_deref()?;
        (0..=self.mount_target_count_in(&subnet.subnet_id)).find_map(|ordinal| {
            assignable_ipv4(cidr_block, ordinal)
                .filter(|address| !self.ipv4_in_use(&subnet.subnet_id, address))
        })
    }

    /// See [`Self::free_ipv4`], over the subnet's own IPv6 block.
    pub fn free_ipv6(&self, subnet: &SubnetPlacement) -> Option<String> {
        let cidr_block = subnet.ipv6_cidr_block.as_deref()?;
        (0..=self.mount_target_count_in(&subnet.subnet_id)).find_map(|ordinal| {
            assignable_ipv6(cidr_block, ordinal)
                .filter(|address| !self.ipv6_in_use(&subnet.subnet_id, address))
        })
    }

    /// How many access points one file system holds — the count alone, without building
    /// the records [`Self::access_points_of`] returns, for the quota check a create runs.
    pub fn access_point_count_of(&self, file_system_id: &str) -> usize {
        self.access_points
            .values()
            .filter(|access_point| access_point.file_system_id == file_system_id)
            .count()
    }

    /// The access points of one file system in creation order — or, when
    /// `file_system_id` is `None`, every access point the account holds in `region`, in
    /// that same order. The one way this service lists access points, so a filtered and an
    /// unfiltered read cannot order them differently, and no read lists another Region's.
    pub fn access_points_of(&self, region: &str, file_system_id: Option<&str>) -> Vec<AccessPoint> {
        let mut access_points: Vec<AccessPoint> = self
            .access_points
            .values()
            .filter(|access_point| access_point.is_in_region(region))
            .filter(|access_point| {
                file_system_id.is_none_or(|id| access_point.file_system_id == id)
            })
            .cloned()
            .collect();
        access_points.sort_by_key(|access_point| access_point.ordinal);
        access_points
    }

    /// Accept a delete of the access point `access_point_id` names: the record moves
    /// into its `deleting` phase and keeps answering reads until the clock removes it
    /// ([`DELETING_FOR`]), which is what makes every delete that reaches a still-present
    /// record succeed. The due instant is pinned by the FIRST accepted delete and is
    /// never postponed by a later one, so repeated or concurrent deletes converge on
    /// exactly one deletion at one instant.
    ///
    /// `false` when no record is present — the id was never minted, or its deletion has
    /// already been materialised — which is the caller's `AccessPointNotFound`.
    pub fn begin_access_point_deletion(
        &mut self,
        access_point_id: &str,
        now: SystemTime,
    ) -> bool {
        let Some(access_point) = self.access_points.get_mut(access_point_id) else {
            return false;
        };
        access_point.life_cycle_state = LIFE_CYCLE_DELETING.to_string();
        if access_point.deleted_at.is_none() {
            access_point.deleted_at = Some(now + DELETING_FOR);
        }
        true
    }

    /// The tag set the resource a `ResourceId` names holds in `region`, or `None` when this
    /// store holds no such resource there. The one way a tag set is read, so every
    /// reporting operation reads the set the writes left, and a resource of another Region
    /// is as absent to a tag read as an id nothing carries.
    pub fn tags_of(&self, region: &str, resource: TaggedResource<'_>) -> Option<&[Tag]> {
        match resource {
            TaggedResource::FileSystem(id) => self
                .file_system_in_region(region, id)
                .map(|held| held.tags.as_slice()),
            TaggedResource::AccessPoint(id) => self
                .access_point_in_region(region, id)
                .map(|held| held.tags.as_slice()),
        }
    }

    /// The same resource's tag set for a WRITE, together with the `Name` its description
    /// derives from the `Name` tag; see [`TaggedRecordMut`]. `None` when this store holds
    /// no such resource in `region`.
    pub fn tagged_record_mut(
        &mut self,
        region: &str,
        resource: TaggedResource<'_>,
    ) -> Option<TaggedRecordMut<'_>> {
        match resource {
            TaggedResource::FileSystem(id) => {
                self.file_system_in_region_mut(region, id).map(|held| TaggedRecordMut {
                    tags: &mut held.tags,
                    name: &mut held.name,
                })
            }
            TaggedResource::AccessPoint(id) => {
                self.access_point_in_region_mut(region, id).map(|held| TaggedRecordMut {
                    tags: &mut held.tags,
                    name: &mut held.name,
                })
            }
        }
    }

    /// The mount targets of one file system, in creation order.
    pub fn mount_targets_of(&self, file_system_id: &str) -> Vec<MountTarget> {
        let mut targets: Vec<MountTarget> = self
            .mount_targets
            .values()
            .filter(|mount_target| mount_target.file_system_id == file_system_id)
            .cloned()
            .collect();
        targets.sort_by_key(|mount_target| mount_target.ordinal);
        targets
    }
}

/// The page size one paginated read gets: its `MaxItems`/`MaxResults` when it names one,
/// else `default`, clamped to [`MAX_PAGE_SIZE`] — the page these operations document they
/// paginate at — so one request cannot amplify into the whole store.
pub fn page_size(max_items: Option<i32>, default: usize) -> usize {
    match max_items {
        Some(requested) => usize::try_from(requested)
            .unwrap_or(default)
            .clamp(1, MAX_PAGE_SIZE),
        None => default.min(MAX_PAGE_SIZE),
    }
}

/// The resource segment an EFS file-system ARN carries
/// (`arn:aws:elasticfilesystem:<region>:<account>:file-system/fs-…`), which is also how
/// an ARN form is told apart from a bare id.
pub const FILE_SYSTEM_ARN_PREFIX: &str = "file-system/";
/// The resource segment an EFS access-point ARN carries; see [`FILE_SYSTEM_ARN_PREFIX`].
pub const ACCESS_POINT_ARN_PREFIX: &str = "access-point/";
/// The prefix of a bare access point id (`fsap-…`). A file system id is `fs-…`, which
/// this is NOT a prefix of, so the two id forms are distinguishable.
pub const ACCESS_POINT_ID_PREFIX: &str = "fsap-";

/// A `FileSystemId` member accepts "either a file system ID or ARN", so reduce either
/// form to the bare `fs-…` id the state is keyed by.
pub fn file_system_id_of(value: &str) -> &str {
    match value.rsplit_once(FILE_SYSTEM_ARN_PREFIX) {
        Some((_, id)) => id,
        None => value,
    }
}

/// The Region segment of an ARN: `arn:<partition>:<service>:<region>:<account>:<resource>`
/// — the Region a resource this emulator minted an ARN for lives in.
pub fn arn_region(arn: &str) -> Option<&str> {
    arn.split(':').nth(3).filter(|region| !region.is_empty())
}

/// The key an idempotency token is held under: the token together with the Region of the
/// request that presented it. A `CreationToken` or `ClientToken` is unique within one
/// Region, so the same token names one resource in each Region and a create in one Region
/// never answers with another Region's resource.
pub fn token_key(region: &str, token: &str) -> (String, String) {
    (region.to_string(), token.to_string())
}

/// An `AccessPointId` member accepts an id or an ARN; reduce either to the bare id.
pub fn access_point_id_of(value: &str) -> &str {
    match value.rsplit_once(ACCESS_POINT_ARN_PREFIX) {
        Some((_, id)) => id,
        None => value,
    }
}

/// The EFS resource a tag-addressed `ResourceId` names, reduced to the bare id the store
/// is keyed by. "You can retrieve tags for EFS file systems and access points using this
/// API endpoint" (`ListTagsForResource$ResourceId`), and the member's modelled pattern
/// admits exactly those two resources, each as a bare id or as its ARN:
/// `^(arn:aws[-a-z]*:elasticfilesystem:[0-9a-z-:]+:(access-point/fsap|file-system/fs)-[0-9a-f]{8,40}|fs(ap)?-[0-9a-f]{8,40})$`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggedResource<'a> {
    /// A `fs-…` file system, keyed in [`ComAmazonawsEfsMagnolioapiserviceV20150201State::file_systems`].
    FileSystem(&'a str),
    /// A `fsap-…` access point, keyed in
    /// [`ComAmazonawsEfsMagnolioapiserviceV20150201State::access_points`].
    AccessPoint(&'a str),
}

/// Which resource a tag-addressed `ResourceId` names: the access-point forms are the
/// `access-point/fsap-…` ARN and the `fsap-…` id, and every other form the modelled
/// pattern admits names a file system.
///
/// One construction for every tag operation of this service, so a tag write and a later
/// tag read can never resolve the same `ResourceId` to two different records.
pub fn tagged_resource(resource_id: &str) -> TaggedResource<'_> {
    if resource_id.contains(ACCESS_POINT_ARN_PREFIX)
        || resource_id.starts_with(ACCESS_POINT_ID_PREFIX)
    {
        TaggedResource::AccessPoint(access_point_id_of(resource_id))
    } else {
        TaggedResource::FileSystem(file_system_id_of(resource_id))
    }
}

/// The tag-carrying parts of one stored resource, for a tag WRITE: its tag set and the
/// `Name` its description reports, which is derived from the `Name` tag
/// (`FileSystemDescription$Name`: "If the file system has a Name tag, Amazon EFS returns
/// the value in this field"; `AccessPointDescription$Name`: "The name of the access
/// point. This is the value of the Name tag.").
///
/// Handed out by [`ComAmazonawsEfsMagnolioapiserviceV20150201State::tagged_record_mut`]
/// so a tag write touches both through one construction and the reported `Name` cannot
/// drift from the stored `Name` tag.
#[derive(Debug)]
pub struct TaggedRecordMut<'a> {
    pub tags: &'a mut Vec<Tag>,
    pub name: &'a mut Option<String>,
}

impl TaggedRecordMut<'_> {
    /// Add `requested` to this resource's tag set by [`merge_tags`], then re-derive the
    /// reported `Name` from the resulting set.
    pub fn apply(&mut self, requested: &[Tag]) {
        merge_tags(self.tags, requested);
        *self.name = name_tag(self.tags);
    }

    /// Remove every tag whose key is in `keys`, then re-derive the reported `Name` from
    /// the resulting set — so removing the `Name` tag also clears the `Name` the
    /// description reports.
    ///
    /// A key the resource does not carry leaves the set as it is: the request asks for
    /// the key to be gone, which it already is, so a repeated removal is idempotent.
    pub fn remove(&mut self, keys: &[String]) {
        self.tags.retain(|tag| !keys.contains(&tag.key));
        *self.name = name_tag(self.tags);
    }
}

/// The Region a request is attributed to: its SigV4 credential scope, which is the
/// Region an AWS SDK signed the call for, else [`DEFAULT_REGION`].
pub fn request_region(parts: &::http::request::Parts) -> String {
    ::emulator_server::sigv4_credential_scope(&parts.headers)
        .map(|scope| scope.region)
        .unwrap_or_else(|| DEFAULT_REGION.to_string())
}

/// Split an Availability Zone name into its Region code and its zone letter. An AZ name
/// is the Region code followed by a letter identifier ("Regions and Zones", Amazon EC2
/// User Guide).
pub fn split_availability_zone_name(az_name: &str) -> Option<(&str, char)> {
    let suffix = az_name.chars().next_back()?;
    if !AZ_SUFFIXES.contains(&suffix) {
        return None;
    }
    let region = az_name.get(..az_name.len() - suffix.len_utf8())?;
    (!region.is_empty()).then_some((region, suffix))
}

/// The Availability Zone ID for an Availability Zone name: `<region abbreviation>-az<n>`
/// — `us-east-1a` -> `use1-az1`, `ap-southeast-1b` -> `apse1-az2`, `eu-central-1c` ->
/// `euc1-az3` ("Availability Zone IDs for your resources", AWS Resource Access Manager
/// User Guide).
pub fn availability_zone_id(az_name: &str) -> String {
    let (region, index) = match split_availability_zone_name(az_name) {
        Some((region, suffix)) => (
            region,
            AZ_SUFFIXES
                .iter()
                .position(|candidate| *candidate == suffix)
                .map_or(1, |position| position + 1),
        ),
        None => (az_name, 1),
    };
    format!("{}-az{index}", region_abbreviation(region))
}

/// The Region abbreviation an Availability Zone ID is prefixed with: the leading
/// geography code whole, then each following word reduced to the initials of its
/// compound-direction parts, with a numeric segment appended as it stands — `us-east-1`
/// -> `use1`, `ap-southeast-1` -> `apse1`, `eu-central-1` -> `euc1`, `us-gov-west-1` ->
/// `usgw1`.
fn region_abbreviation(region: &str) -> String {
    let mut abbreviation = String::new();
    for (index, segment) in region.split('-').enumerate() {
        if index == 0 || segment.bytes().all(|byte| byte.is_ascii_digit()) {
            abbreviation.push_str(segment);
        } else {
            abbreviation.push_str(&compound_initials(segment));
        }
    }
    abbreviation
}

/// The initials of a direction word's compound parts: `southeast` -> `se`, `east` ->
/// `e`, `central` -> `c`. A word that is not built from those parts contributes its own
/// first letter (`gov` -> `g`).
fn compound_initials(word: &str) -> String {
    /// The direction words an AWS Region code is built from.
    const PARTS: [&str; 5] = ["north", "south", "east", "west", "central"];

    let mut initials = String::new();
    let mut rest = word;
    while !rest.is_empty() {
        match PARTS.iter().find(|part| rest.starts_with(**part)) {
            Some(part) => {
                if let Some(first) = part.chars().next() {
                    initials.push(first);
                }
                rest = &rest[part.len()..];
            }
            None => {
                if let Some(first) = rest.chars().next() {
                    initials.push(first);
                }
                break;
            }
        }
    }
    initials
}

/// The `alias/` resource prefix a KMS alias carries, bare or inside an ARN, which is how
/// an alias is told apart from the key it points at. Both forms appear in the modelled
/// `KmsKeyId` pattern (`smithy_query(query="shape",shape="KmsKeyId")`).
pub const KMS_ALIAS_PREFIX: &str = "alias/";

/// The seed a KMS key id derived from an alias name is finalised from. A fixed salt, so
/// a derived key id can never collide with an id this store minted from its own counter.
const KMS_ALIAS_SEED: u64 = 0x4B4D_5341_4C49_4153;

/// The KEY IDENTIFIER EFS reports for an encrypted file system's KMS key.
///
/// `CreateFileSystem$KmsKeyId` accepts "the ID of the KMS key that you want to use" as a
/// key id, a key ARN, an alias or an alias ARN, and `FileSystemDescription$KmsKeyId` is
/// "the ID of an KMS key used to protect the encrypted file system" — the key itself. An
/// alias is a pointer to a key and not a key, so an alias in the request is RESOLVED to
/// the key ARN of the key it names (`arn:aws:kms:<region>:<account>:key/<key id>`, one of
/// the forms the modelled pattern admits), rather than echoed: a client that feeds the
/// reported value to KMS or pins it against a configured CMK needs the key.
///
/// The key an alias resolves to is derived from the alias name, so one alias always names
/// the same key and two aliases never name the same one, without this service standing up
/// a KMS key store of its own.
pub fn kms_key_arn(key: &str, region: &str) -> String {
    let is_arn = key.starts_with("arn:");
    // An ARN names the Region its key lives in; a bare form lives in the request's.
    let region = if is_arn {
        arn_region(key).unwrap_or(region)
    } else {
        region
    };
    // The resource segment of an ARN (`key/…` or `alias/…`) is its last colon field.
    let resource = if is_arn {
        key.rsplit(':').next().unwrap_or(key)
    } else {
        key
    };
    match resource.strip_prefix(KMS_ALIAS_PREFIX) {
        Some(alias_name) => ::engine::emulator_arn(
            "kms",
            region,
            &format!("key/{}", kms_key_id_of_alias(alias_name)),
        ),
        // A key ARN already names the key, in the account that owns it.
        None if is_arn => key.to_string(),
        None => ::engine::emulator_arn("kms", region, &format!("key/{key}")),
    }
}

/// The key id the KMS alias `alias_name` resolves to: `8-4-4-4-12` lowercase hex digits,
/// the key-id form the modelled `KmsKeyId` pattern admits.
///
/// Derived from the alias name through [`digest_of`] and [`hex_of`], so the resolution is
/// stable — every read of a file system created under one alias reports the same key — and
/// injective in practice, so distinct aliases resolve to distinct keys.
fn kms_key_id_of_alias(alias_name: &str) -> String {
    let seed = KMS_ALIAS_SEED ^ digest_of(alias_name);
    let digits = format!(
        "{}{}",
        hex_of(seed),
        hex_of(seed.wrapping_add(SPLITMIX64_STEP))
    );
    format!(
        "{}-{}-{}-{}-{}",
        &digits[..8],
        &digits[8..12],
        &digits[12..16],
        &digits[16..20],
        &digits[20..32]
    )
}

/// A 64-bit digest of `value`, from the hasher the standard library ships: a name a
/// request carries derives the same emulated resource on every call, with no hash
/// algorithm written here and no dependency added for one.
fn digest_of(value: &str) -> u64 {
    use ::std::hash::{Hash, Hasher};

    let mut hasher = ::std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// A value a request named, as EFS renders it inside an error message: in single
/// quotes, so the value can be lifted back out of the sentence by a client or a log
/// reader. Recorded EFS errors show the construction on both the id of a resource and
/// the creation token of a request ("File system 'fs-…' does not exist.", "File system
/// 'fs-…' already exists with creation token '…'").
pub fn quoted(value: &str) -> String {
    format!("'{value}'")
}

/// The noun EFS names a file system by in its messages; see [`does_not_exist`].
pub const FILE_SYSTEM_NOUN: &str = "File system";
/// The noun EFS names a mount target by in its messages; see [`does_not_exist`].
pub const MOUNT_TARGET_NOUN: &str = "Mount target";
/// The noun EFS names an access point by in its messages; see [`does_not_exist`].
pub const ACCESS_POINT_NOUN: &str = "Access point";

/// The single construction behind every "not found" message this service emits:
/// `<Noun> '<id>' does not exist.` — the noun of the resource the request asked for,
/// then the id the REQUEST named in single quotes ([`quoted`]), in a sentence
/// terminated with a period.
///
/// Built here once rather than per handler, so the same request-derived sentence is
/// reached through every entry point that resolves an id (describe, delete, create).
pub fn does_not_exist(noun: &str, id: &str) -> String {
    format!("{noun} {} does not exist.", quoted(id))
}

/// `FileSystemNotFound`'s message — "Returned if the specified `FileSystemId` value
/// doesn't exist in the requester's Amazon Web Services account": the requested
/// `FileSystemId`, rendered by [`does_not_exist`].
pub fn file_system_not_found_message(file_system_id: &str) -> String {
    does_not_exist(FILE_SYSTEM_NOUN, file_system_id)
}

/// `MountTargetNotFound`'s message — "Returned if there is no mount target with the
/// specified ID found in the caller's Amazon Web Services account".
pub fn mount_target_not_found_message(mount_target_id: &str) -> String {
    does_not_exist(MOUNT_TARGET_NOUN, mount_target_id)
}

/// `SubnetNotFound`'s message — "Returned if there is no subnet with ID SubnetId provided
/// in the request": "The subnet ID '" then the `SubnetId` the REQUEST named ([`quoted`])
/// then "' does not exist", with nothing else interpolated.
pub fn subnet_not_found_message(subnet_id: &str) -> String {
    format!("The subnet ID {} does not exist", quoted(subnet_id))
}

/// `MountTargetConflict`'s message for the per-Availability-Zone restriction — "there can
/// be only one mount target per Availability Zone".
///
/// FIXED text with no variable part: the refusal names neither the file system, nor the
/// mount target already in the zone, nor the zone itself, and it is the same sentence
/// whether the retried subnet is the one the existing mount target sits in or another
/// subnet of that same zone, because the restriction is keyed on the zone.
pub const MOUNT_TARGET_ZONE_CONFLICT_MESSAGE: &str = "mount target already exists in this AZ";

/// `FileSystemInUse`'s message on `DeleteFileSystem` — "Returned if a file system has
/// mount targets": "The file system '" then the `FileSystemId` the REQUEST named
/// ([`quoted`]) then "' cannot be deleted because it has mount targets. You must delete the
/// mount targets, and then try again."
///
/// The file system's id is the one variable part; HOW MANY mount targets it has is not
/// reported.
pub fn file_system_in_use_message(file_system_id: &str) -> String {
    format!(
        "The file system {} cannot be deleted because it has mount targets. You must delete \
         the mount targets, and then try again.",
        quoted(file_system_id)
    )
}

/// `AccessPointNotFound`'s message — "Returned if the specified `AccessPointId` value
/// doesn't exist in the requester's Amazon Web Services account".
pub fn access_point_not_found_message(access_point_id: &str) -> String {
    does_not_exist(ACCESS_POINT_NOUN, access_point_id)
}

/// `ReplicationNotFound`'s message on the replication READ
/// (`DescribeReplicationConfigurations`) — the refusal reports that the request's filter
/// matched no replication configuration, so the sentence is FIXED text: it interpolates
/// nothing from the request or from state (no file-system id, no member name), and is
/// terminated with a period.
pub const NO_REPLICATIONS_FOUND_MESSAGE: &str = "No replications found.";

/// `ReplicationNotFound`'s message on `DeleteReplicationConfiguration` — the refusal
/// names the file system whose configuration could not be found, so the sentence is
/// "Cannot find a replication configuration for file system " plus the `FileSystemId`
/// the REQUEST named (bare, not [`quoted`]), terminated with a period.
pub fn replication_configuration_not_found_message(file_system_id: &str) -> String {
    format!("Cannot find a replication configuration for file system {file_system_id}.")
}

/// `PolicyNotFound`'s refusal, as BOTH policy reads of this service answer it while the
/// file system carries no policy of the kind asked for.
///
/// It carries NO sentence: the refusal reports the error class and nothing from the
/// request or from state, so the `Message` member is absent (the error document still
/// carries the key, as JSON `null` — see [`crate::service::wire`]). Its `ErrorCode`
/// member, which the model leaves OPTIONAL, IS filled: the policy reads report their
/// class in the body as well as in the `x-amzn-errortype` header. Built here once, so
/// the backup-policy read and the file-system-policy read refuse identically.
pub fn policy_not_found() -> PolicyNotFound {
    PolicyNotFound {
        error_code: Some("PolicyNotFound".to_string()),
        message: None,
    }
}

/// `FileSystemAlreadyExists`' message — "Returned if the file system you are trying to
/// create already exists, with the creation token you provided". The one piece of
/// actionable data is WHICH file system already holds the token, so the message names
/// the existing record's id and the `CreationToken` the request carried, each
/// single-quoted ([`quoted`]).
pub fn file_system_already_exists_message(
    existing_file_system_id: &str,
    creation_token: &str,
) -> String {
    format!(
        "{FILE_SYSTEM_NOUN} {} already exists with creation token {}",
        quoted(existing_file_system_id),
        quoted(creation_token)
    )
}

/// The `BadRequest` sentence every throughput request that resolves to the
/// `provisioned` mode ([`THROUGHPUT_MODE_PROVISIONED`]) and carries no
/// `ProvisionedThroughputInMibps` — neither on the request nor already on the record —
/// is refused with. EFS states the rule in prose ("Required if ThroughputMode is set to
/// provisioned") and the sentence that announces it is FIXED text: it interpolates
/// nothing from the request or from state (no file-system id, no member name, no limit),
/// and is terminated with a period.
///
/// Held here once rather than per handler, so `CreateFileSystem` and `UpdateFileSystem`
/// — the two entry points that resolve a throughput mode — announce the one rule with
/// the one sentence.
pub const PROVISIONED_THROUGHPUT_REQUIRED_MESSAGE: &str =
    "Provisioned throughput must be set for file systems that use provisioned throughput mode.";

/// Why a caller-supplied tag list cannot be stored, as the `BadRequest` sentence to
/// refuse with — `None` when the list is storable. Two rules, one per resource this
/// service tags: the list holds at most [`MAX_TAGS_PER_RESOURCE`] tags, and "each key
/// must be unique" (`Tags`). The modelled list carries no length bound, so the quota is
/// checked first and the key scan then runs over a bounded list through a set, not a
/// nested loop.
///
/// Built here once rather than per handler, so every operation that accepts a tag list
/// refuses it with the same sentence.
pub fn tag_list_problem(tags: &[Tag]) -> Option<String> {
    if tags.len() > MAX_TAGS_PER_RESOURCE {
        return Some(format!(
            "Tags must hold at most {MAX_TAGS_PER_RESOURCE} tags; got {}",
            tags.len()
        ));
    }
    let mut keys = BTreeSet::new();
    for tag in tags {
        if !keys.insert(tag.key.as_str()) {
            return Some(format!(
                "Tags must each have a unique Key; Key {} appears more than once",
                tag.key
            ));
        }
    }
    None
}

/// Why a tag write cannot be stored, as the `BadRequest` sentence to refuse it with —
/// `None` when it can be. Two rules, applied to the set the write LEAVES rather than to
/// the request alone: the caller-supplied list must itself be storable
/// ([`tag_list_problem`]), and the resulting set must stay inside the published quota. A
/// requested key the resource already carries replaces a value instead of adding a tag,
/// so only the keys that are new count towards the quota.
///
/// Built here once rather than per handler, so `TagResource` and the deprecated
/// `CreateTags` — two write paths onto ONE stored tag set — refuse the same write the
/// same way.
pub fn tag_write_problem(held: &[Tag], requested: &[Tag], resource_id: &str) -> Option<String> {
    if let Some(problem) = tag_list_problem(requested) {
        return Some(problem);
    }
    let added = requested
        .iter()
        .filter(|tag| !held.iter().any(|tag_held| tag_held.key == tag.key))
        .count();
    let resulting = held.len() + added;
    (resulting > MAX_TAGS_PER_RESOURCE).then(|| {
        format!(
            "resource {} would hold {resulting} tags, more than the maximum of {}",
            quoted(resource_id),
            MAX_TAGS_PER_RESOURCE
        )
    })
}

/// The tag key whose value a resource's reported `Name` is: "Name your file system on
/// creation by including a "Key":"Name","Value":"{value}" key-value pair"
/// (`CreateFileSystem$Tags`), and an access point's `Name` "is the value of the Name
/// tag".
pub const NAME_TAG_KEY: &str = "Name";

/// The `Name` a description reports for a resource holding `tags`: the value of its
/// [`NAME_TAG_KEY`] tag, and `None` while it carries none.
///
/// One construction, reached by every operation that stores a tag set, so a create and a
/// later tag write report the member the same way.
pub fn name_tag(tags: &[Tag]) -> Option<String> {
    tags.iter()
        .find(|tag| tag.key == NAME_TAG_KEY)
        .map(|tag| tag.value.clone())
}

/// Add a caller-supplied tag list to a stored one, in place.
///
/// A tag key identifies a tag on a resource — "each key must be unique" (`Tags`) — so a
/// requested key the resource already carries REPLACES that key's value and a key it does
/// not carry is appended, leaving the order the keys were first set in untouched. A
/// request may therefore be replayed without growing the set.
pub fn merge_tags(stored: &mut Vec<Tag>, requested: &[Tag]) {
    for tag in requested {
        match stored.iter_mut().find(|held| held.key == tag.key) {
            Some(held) => held.value = tag.value.clone(),
            None => stored.push(tag.clone()),
        }
    }
}

/// A `SystemTime` as the modelled `Timestamp`. EFS reports a file system's
/// `CreationTime` and its `SizeInBytes.Timestamp` as "the integer number of seconds
/// since 1970-01-01T00:00:00Z".
pub fn epoch_seconds(time: SystemTime) -> ::aws_smithy_types::DateTime {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    ::aws_smithy_types::DateTime::from_secs(seconds)
}

/// This service's store in the shared engine: call it with a handler's `&*self.engine`.
///
/// Answer `None` with a modelled server error, never with a fresh engine.
pub fn service_state<Eng: Send + Sync + 'static>(
    engine: &Eng,
) -> Option<::engine::ServiceState<ComAmazonawsEfsMagnolioapiserviceV20150201State>> {
    (engine as &dyn ::std::any::Any)
        .downcast_ref::<::engine::InMemoryEngine>()
        .map(::engine::InMemoryEngine::state::<ComAmazonawsEfsMagnolioapiserviceV20150201State>)
}
