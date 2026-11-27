// SPDX-License-Identifier: CC0-1.0

//! `AWS::RDS::DBInstance`, as it lives in the Amazon RDS service itself.
//!
//! A DB instance is not a record of this service: `rds:CreateDBInstance` creates it,
//! `rds:DescribeDBInstances` reports it, `rds:ModifyDBInstance` changes it and
//! `rds:DeleteDBInstance` removes it — and Amazon RDS reports a lifecycle of its own for each
//! of those calls (`creating`, `modifying`, `deleting`, `available`), which is what a request
//! of this service follows ([`progress`]). Every answer here is therefore a call on THAT
//! service's own API, dispatched in process ([`in_process_rds`]) rather than a write into a
//! store of this one: a DB instance any API created is one this service resolves, and one that
//! service no longer holds is one it reports as not found.
//!
//! ## The resource model
//!
//! Catalog source: the `AWS::RDS::DBInstance` resource provider schema's `properties`, whose
//! `primaryIdentifier` is `/properties/DBInstanceIdentifier` — the name the DB instance answers
//! to, which Amazon RDS stores in lower case (the schema's `propertyTransform` for it is
//! `$lowercase(DBInstanceIdentifier)`) — and whose `readOnlyProperties` are what that service
//! computes ([`crate::state::read_only_properties`] holds them).
//!
//! The model a read reports is what `DescribeDBInstances` answers under those property names.
//! Where the schema and the API spell a value differently, the schema's form is reported: the
//! storage size and the port are the TEXT the schema declares them as, a membership list
//! (`VpcSecurityGroups`, `DBParameterGroups`, `OptionGroupMemberships`) is the one name or the
//! names the schema's property takes, and the subnet group is reported by its name. The secrets
//! a create SETS — the master password above all — are the type's `writeOnlyProperties`
//! ([`crate::state::write_only_properties`]), so no model this service reports carries one.
//!
//! The properties of a DB instance this handler does not create or change — restores from a
//! snapshot or a point in time, read replicas, Active Directory domains, processor features,
//! associated roles, the managed master-user secret and the rest of [`NOT_APPLIED`] — may be
//! carried by a model only with the value a read reports, which for each of them is none; so
//! asking for one is refused rather than accepted and dropped.
//!
//! ## What a refusal carries
//!
//! A call Amazon RDS refused is reported as that service's own verdict ([`refusal_of`]): the
//! error code it named decides the `HandlerErrorCode` the resource operation request fails
//! with, and the message it worded is the diagnostic. Nothing here re-words it.

use ::std::collections::BTreeMap;

use ::serde_json::{Map, Value};

use super::{
    answered_error, count, flag, tag_entries, text, text_list, Progress, Refusal,
    MAX_OWNING_PAGES, TAGS, TAG_KEY, TAG_VALUE,
};

/// The `TypeName` this module stands behind.
pub const TYPE_NAME: &str = "AWS::RDS::DBInstance";

/// The property that carries the type's primary identifier, which its schema's
/// `primaryIdentifier` points at (`/properties/DBInstanceIdentifier`).
pub const IDENTIFIER_PROPERTY: &str = "DBInstanceIdentifier";

/// The properties of the type's schema this handler reads, creates and (where Amazon RDS lets
/// a DB instance change) modifies.
const ALLOCATED_STORAGE: &str = "AllocatedStorage";
const AUTO_MINOR_VERSION_UPGRADE: &str = "AutoMinorVersionUpgrade";
const AVAILABILITY_ZONE: &str = "AvailabilityZone";
const BACKUP_RETENTION_PERIOD: &str = "BackupRetentionPeriod";
const CA_CERTIFICATE_IDENTIFIER: &str = "CACertificateIdentifier";
const COPY_TAGS_TO_SNAPSHOT: &str = "CopyTagsToSnapshot";
const DB_CLUSTER_IDENTIFIER: &str = "DBClusterIdentifier";
const DB_INSTANCE_CLASS: &str = "DBInstanceClass";
const DB_NAME: &str = "DBName";
const DB_PARAMETER_GROUP_NAME: &str = "DBParameterGroupName";
const DB_SUBNET_GROUP_NAME: &str = "DBSubnetGroupName";
const DELETION_PROTECTION: &str = "DeletionProtection";
const ENABLE_CLOUDWATCH_LOGS_EXPORTS: &str = "EnableCloudwatchLogsExports";
const ENABLE_IAM_DATABASE_AUTHENTICATION: &str = "EnableIAMDatabaseAuthentication";
const ENABLE_PERFORMANCE_INSIGHTS: &str = "EnablePerformanceInsights";
const ENGINE: &str = "Engine";
const ENGINE_VERSION: &str = "EngineVersion";
const IOPS: &str = "Iops";
const KMS_KEY_ID: &str = "KmsKeyId";
const LICENSE_MODEL: &str = "LicenseModel";
const MASTER_USER_PASSWORD: &str = "MasterUserPassword";
const MASTER_USERNAME: &str = "MasterUsername";
const MAX_ALLOCATED_STORAGE: &str = "MaxAllocatedStorage";
const MONITORING_INTERVAL: &str = "MonitoringInterval";
const MONITORING_ROLE_ARN: &str = "MonitoringRoleArn";
const MULTI_AZ: &str = "MultiAZ";
const NETWORK_TYPE: &str = "NetworkType";
const OPTION_GROUP_NAME: &str = "OptionGroupName";
const PORT: &str = "Port";
const PREFERRED_BACKUP_WINDOW: &str = "PreferredBackupWindow";
const PREFERRED_MAINTENANCE_WINDOW: &str = "PreferredMaintenanceWindow";
const PUBLICLY_ACCESSIBLE: &str = "PubliclyAccessible";
const STORAGE_ENCRYPTED: &str = "StorageEncrypted";
const STORAGE_THROUGHPUT: &str = "StorageThroughput";
const STORAGE_TYPE: &str = "StorageType";
const VPC_SECURITY_GROUPS: &str = "VPCSecurityGroups";

/// Two switches about HOW a call is made rather than what the DB instance is: whether a
/// modification is applied now or in the next maintenance window, and whether a major engine
/// version upgrade is allowed. This handler applies every modification immediately, so a model
/// may state the first only as `true`; the second is passed on to the modification it allows.
const APPLY_IMMEDIATELY: &str = "ApplyImmediately";
const ALLOW_MAJOR_VERSION_UPGRADE: &str = "AllowMajorVersionUpgrade";

/// The properties a read reports that Amazon RDS computes — the type's `readOnlyProperties`
/// this module renders — and the members of the two structured ones.
const CERTIFICATE_DETAILS: &str = "CertificateDetails";
const CA_IDENTIFIER: &str = "CAIdentifier";
const VALID_TILL: &str = "ValidTill";
const DB_INSTANCE_ARN: &str = "DBInstanceArn";
const DB_INSTANCE_STATUS: &str = "DBInstanceStatus";
const DBI_RESOURCE_ID: &str = "DbiResourceId";
const ENDPOINT: &str = "Endpoint";
const ENDPOINT_ADDRESS: &str = "Address";
const ENDPOINT_PORT: &str = "Port";
const ENDPOINT_HOSTED_ZONE_ID: &str = "HostedZoneId";
const INSTANCE_CREATE_TIME: &str = "InstanceCreateTime";
const LATEST_RESTORABLE_TIME: &str = "LatestRestorableTime";
const READ_REPLICA_DB_INSTANCE_IDENTIFIERS: &str = "ReadReplicaDBInstanceIdentifiers";
const SECONDARY_AVAILABILITY_ZONE: &str = "SecondaryAvailabilityZone";

/// The properties of the type's schema this handler neither creates, changes nor reports.
const NOT_APPLIED: &[&str] = &[
    "AdditionalStorageVolumes",
    "AssociatedRoles",
    "AutomaticBackupReplicationKmsKeyId",
    "AutomaticBackupReplicationRegion",
    "AutomaticBackupReplicationRetentionPeriod",
    "BackupTarget",
    "CertificateRotationRestart",
    "CharacterSetName",
    "CustomIAMInstanceProfile",
    "DBClusterSnapshotIdentifier",
    "DBSecurityGroups",
    "DBSnapshotIdentifier",
    "DBSystemId",
    "DatabaseInsightsMode",
    "DedicatedLogVolume",
    "DeleteAutomatedBackups",
    "Domain",
    "DomainAuthSecretArn",
    "DomainDnsIps",
    "DomainFqdn",
    "DomainIAMRoleName",
    "DomainOu",
    "EngineLifecycleSupport",
    "ManageMasterUserPassword",
    "MasterUserAuthenticationType",
    "MasterUserSecret",
    "NcharCharacterSetName",
    "PerformanceInsightsKMSKeyId",
    "PerformanceInsightsRetentionPeriod",
    "ProcessorFeatures",
    "PromotionTier",
    "ReplicaMode",
    "RestoreTime",
    "SourceDBClusterIdentifier",
    "SourceDBInstanceAutomatedBackupsArn",
    "SourceDBInstanceIdentifier",
    "SourceDbiResourceId",
    "SourceRegion",
    "TdeCredentialArn",
    "TdeCredentialPassword",
    "Timezone",
    "UseDefaultProcessorFeatures",
    "UseLatestRestorableTime",
];

/// The properties a model may CHANGE on a DB instance that exists: the ones
/// `ModifyDBInstance` (or, for the tags, that service's tagging calls) takes a member for, and
/// the two switches about how a modification is made.
const MODIFIABLE: &[&str] = &[
    ALLOCATED_STORAGE,
    ALLOW_MAJOR_VERSION_UPGRADE,
    APPLY_IMMEDIATELY,
    AUTO_MINOR_VERSION_UPGRADE,
    BACKUP_RETENTION_PERIOD,
    CA_CERTIFICATE_IDENTIFIER,
    COPY_TAGS_TO_SNAPSHOT,
    DB_INSTANCE_CLASS,
    DB_PARAMETER_GROUP_NAME,
    DELETION_PROTECTION,
    ENABLE_CLOUDWATCH_LOGS_EXPORTS,
    ENABLE_IAM_DATABASE_AUTHENTICATION,
    ENABLE_PERFORMANCE_INSIGHTS,
    ENGINE_VERSION,
    IOPS,
    LICENSE_MODEL,
    MASTER_USER_PASSWORD,
    MAX_ALLOCATED_STORAGE,
    MONITORING_INTERVAL,
    MONITORING_ROLE_ARN,
    MULTI_AZ,
    NETWORK_TYPE,
    OPTION_GROUP_NAME,
    PORT,
    PREFERRED_BACKUP_WINDOW,
    PREFERRED_MAINTENANCE_WINDOW,
    PUBLICLY_ACCESSIBLE,
    STORAGE_THROUGHPUT,
    STORAGE_TYPE,
    TAGS,
    VPC_SECURITY_GROUPS,
];

/// The statuses in which Amazon RDS is still carrying out a call on the DB instance, so a
/// request following that call is still running.
const TRANSITIONAL_STATUSES: &[&str] = &[
    "creating",
    "backing-up",
    "modifying",
    "configuring-enhanced-monitoring",
    "configuring-iam-database-auth",
    "configuring-log-exports",
    "converting-to-vpc",
    "maintenance",
    "moving-to-vpc",
    "rebooting",
    "renaming",
    "resetting-master-credentials",
    "starting",
    "storage-optimization",
    "upgrading",
];

/// The status a DB instance settles in once a create or a modification has been carried out.
const AVAILABLE: &str = "available";

/// Whether `property` is one of this type's the OWNING service COMPUTES — the schema's
/// `readOnlyProperties`, which this crate's one catalogue of them holds — beside the identifier,
/// which a create may name but no model applied to a DB instance that exists may change.
fn read_only_properties() -> Vec<String> {
    crate::state::read_only_properties(TYPE_NAME, IDENTIFIER_PROPERTY)
}

/// The DB instance `identifier` names in `region`, as Amazon RDS's own read reports it, or
/// `None` when that service holds no DB instance under it.
pub async fn read(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
) -> Option<Value> {
    held(&in_process_rds(ctx, region), identifier)
        .await
        .map(|instance| model(&instance))
}

/// The DB instance `identifier` names, as Amazon RDS reports it — or `None` for one that
/// service does not hold. Amazon RDS answers to the identifier in any case, and stores it in
/// lower case.
async fn held(
    client: &::aws_sdk_rds::Client,
    identifier: &str,
) -> Option<::aws_sdk_rds::types::DbInstance> {
    client
        .describe_db_instances()
        .db_instance_identifier(identifier)
        .send()
        .await
        .ok()?
        .db_instances?
        .into_iter()
        .next()
}

/// The DB instances Amazon RDS holds in `region`, as `(primary identifier, resource model)` in
/// identifier order: at most `limit` of them, and only those whose identifier sorts AFTER
/// `after`.
///
/// `DescribeDBInstances` reports them one bounded page at a time, while a resource listing of
/// this service pages in IDENTIFIER order, so the pages are walked and the window kept as they
/// go. The page carries every member a read of one DB instance does, so the window is reported
/// from it directly. A page that service did not answer ends the walk.
pub async fn list(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    after: Option<&str>,
    limit: usize,
) -> Vec<(String, Value)> {
    let client = in_process_rds(ctx, region);
    let mut window: BTreeMap<String, Value> = BTreeMap::new();
    let mut marker: Option<String> = None;
    for _ in 0..MAX_OWNING_PAGES {
        let Ok(page) = client
            .describe_db_instances()
            .set_marker(marker.clone())
            .send()
            .await
        else {
            break;
        };
        for instance in page.db_instances.unwrap_or_default() {
            let Some(identifier) = instance.db_instance_identifier.clone() else {
                continue;
            };
            if after.is_none_or(|after| identifier.as_str() > after) {
                window.insert(identifier, model(&instance));
            }
        }
        while window.len() > limit {
            window.pop_last();
        }
        marker = page.marker;
        if marker.is_none() {
            break;
        }
    }
    window.into_iter().collect()
}

/// Create the DB instance the resource model `properties` describes, in `region`, and answer the
/// identifier Amazon RDS stored it under — the primary identifier the resource then has.
///
/// "DBInstanceClass" and "Engine" are the members `CreateDBInstance` requires beside the
/// identifier, so a model stating neither describes no DB instance that could be created. A
/// model naming no identifier is created under one this handler picks, exactly as a resource
/// whose schema makes its name optional is.
pub async fn create(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    properties: &Value,
) -> Result<String, Refusal> {
    let desired = DesiredInstance::read(properties, None)?;
    let (Some(class), Some(engine)) = (desired.db_instance_class.clone(), desired.engine.clone())
    else {
        return Err(Refusal::invalid(format!(
            "{DB_INSTANCE_CLASS} and {ENGINE} are required to create a resource of type \
             {TYPE_NAME}"
        )));
    };
    let identifier = desired
        .identifier
        .clone()
        .unwrap_or_else(generated_identifier);
    in_process_rds(ctx, region)
        .create_db_instance()
        .db_instance_identifier(identifier)
        .db_instance_class(class)
        .engine(engine)
        .set_engine_version(desired.engine_version.clone())
        .set_master_username(desired.master_username.clone())
        .set_master_user_password(desired.master_user_password.clone())
        .set_db_name(desired.db_name.clone())
        .set_allocated_storage(desired.allocated_storage)
        .set_max_allocated_storage(desired.max_allocated_storage)
        .set_storage_type(desired.storage_type.clone())
        .set_iops(desired.iops)
        .set_storage_throughput(desired.storage_throughput)
        .set_storage_encrypted(desired.storage_encrypted)
        .set_kms_key_id(desired.kms_key_id.clone())
        .set_availability_zone(desired.availability_zone.clone())
        .set_multi_az(desired.multi_az)
        .set_publicly_accessible(desired.publicly_accessible)
        .set_port(desired.port)
        .set_db_subnet_group_name(desired.db_subnet_group_name.clone())
        .set_vpc_security_group_ids(desired.vpc_security_groups.clone())
        .set_db_parameter_group_name(desired.db_parameter_group_name.clone())
        .set_option_group_name(desired.option_group_name.clone())
        .set_backup_retention_period(desired.backup_retention_period)
        .set_preferred_backup_window(desired.preferred_backup_window.clone())
        .set_preferred_maintenance_window(desired.preferred_maintenance_window.clone())
        .set_auto_minor_version_upgrade(desired.auto_minor_version_upgrade)
        .set_copy_tags_to_snapshot(desired.copy_tags_to_snapshot)
        .set_deletion_protection(desired.deletion_protection)
        .set_enable_iam_database_authentication(desired.enable_iam_database_authentication)
        .set_enable_performance_insights(desired.enable_performance_insights)
        .set_monitoring_interval(desired.monitoring_interval)
        .set_monitoring_role_arn(desired.monitoring_role_arn.clone())
        .set_license_model(desired.license_model.clone())
        .set_ca_certificate_identifier(desired.ca_certificate_identifier.clone())
        .set_enable_cloudwatch_logs_exports(desired.enable_cloudwatch_logs_exports.clone())
        .set_network_type(desired.network_type.clone())
        .set_db_cluster_identifier(desired.db_cluster_identifier.clone())
        .set_tags(rds_tags(&desired.tags))
        .send()
        .await
        .map_err(|error| refusal_of(error, Call::Create))?
        .db_instance
        .and_then(|instance| instance.db_instance_identifier)
        .ok_or_else(|| Refusal::rejected(NO_IDENTIFIER.to_string()))
}

/// What a create answers with when Amazon RDS reported no identifier for the DB instance it
/// made: nothing names the resource, so the request fails rather than reporting a success with
/// no identifier.
const NO_IDENTIFIER: &str = "Amazon RDS reported no DBInstanceIdentifier for the DB instance it created";

/// The identifier a DB instance whose model names none is created under: "must contain from 1
/// to 63 letters, numbers, or hyphens", the first a letter — a fixed prefix and the hex digits
/// of a fresh UUID.
fn generated_identifier() -> String {
    let digits = ::uuid::Uuid::new_v4().simple().to_string();
    format!("db-{}", &digits[..20])
}

/// Apply the resource model `properties` to the DB instance `identifier` names in `region`.
///
/// `ModifyDBInstance` is the one call that changes a DB instance that exists, and it is made
/// with the members whose value the model CHANGES — every one of them applied immediately —
/// so a model that changes nothing but the tags makes no modification at all. The tags are
/// changed by that service's tagging calls (`AddTagsToResource`, `RemoveTagsFromResource`).
pub async fn update(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
    properties: &Value,
) -> Result<(), Refusal> {
    let client = in_process_rds(ctx, region);
    let instance = held(&client, identifier).await.ok_or(Refusal::NotFound)?;
    let held_model = model(&instance);
    let desired = DesiredInstance::read(properties, Some(&held_model))?;
    let changed = |property: &str| properties.get(property) != held_model.get(property);
    // A property `ModifyDBInstance` takes no member for — the engine, the Availability Zone —
    // cannot change in place, so a model that changes one asks for work no call here carries
    // out, which is refused rather than dropped.
    if let Some(model) = properties.as_object() {
        let computed = read_only_properties();
        for property in model.keys() {
            if changed(property)
                && !MODIFIABLE.contains(&property.as_str())
                && !computed.contains(property)
            {
                return Err(Refusal::invalid(format!(
                    "{property} of a {TYPE_NAME} that exists is not something this emulator's \
                     handler changes"
                )));
            }
        }
    }
    let mut request = client
        .modify_db_instance()
        .db_instance_identifier(identifier)
        .apply_immediately(true);
    let mut modifies = false;
    macro_rules! when_changed {
        ($property:expr, $setter:ident, $value:expr) => {
            if changed($property) {
                request = request.$setter($value);
                modifies = true;
            }
        };
    }
    when_changed!(DB_INSTANCE_CLASS, set_db_instance_class, desired.db_instance_class.clone());
    when_changed!(ALLOCATED_STORAGE, set_allocated_storage, desired.allocated_storage);
    when_changed!(MAX_ALLOCATED_STORAGE, set_max_allocated_storage, desired.max_allocated_storage);
    when_changed!(STORAGE_TYPE, set_storage_type, desired.storage_type.clone());
    when_changed!(IOPS, set_iops, desired.iops);
    when_changed!(STORAGE_THROUGHPUT, set_storage_throughput, desired.storage_throughput);
    when_changed!(ENGINE_VERSION, set_engine_version, desired.engine_version.clone());
    when_changed!(MULTI_AZ, set_multi_az, desired.multi_az);
    when_changed!(PUBLICLY_ACCESSIBLE, set_publicly_accessible, desired.publicly_accessible);
    when_changed!(PORT, set_db_port_number, desired.port);
    when_changed!(VPC_SECURITY_GROUPS, set_vpc_security_group_ids, desired.vpc_security_groups.clone());
    when_changed!(
        DB_PARAMETER_GROUP_NAME,
        set_db_parameter_group_name,
        desired.db_parameter_group_name.clone()
    );
    when_changed!(OPTION_GROUP_NAME, set_option_group_name, desired.option_group_name.clone());
    when_changed!(BACKUP_RETENTION_PERIOD, set_backup_retention_period, desired.backup_retention_period);
    when_changed!(
        PREFERRED_BACKUP_WINDOW,
        set_preferred_backup_window,
        desired.preferred_backup_window.clone()
    );
    when_changed!(
        PREFERRED_MAINTENANCE_WINDOW,
        set_preferred_maintenance_window,
        desired.preferred_maintenance_window.clone()
    );
    when_changed!(
        AUTO_MINOR_VERSION_UPGRADE,
        set_auto_minor_version_upgrade,
        desired.auto_minor_version_upgrade
    );
    when_changed!(COPY_TAGS_TO_SNAPSHOT, set_copy_tags_to_snapshot, desired.copy_tags_to_snapshot);
    when_changed!(DELETION_PROTECTION, set_deletion_protection, desired.deletion_protection);
    when_changed!(
        ENABLE_IAM_DATABASE_AUTHENTICATION,
        set_enable_iam_database_authentication,
        desired.enable_iam_database_authentication
    );
    when_changed!(
        ENABLE_PERFORMANCE_INSIGHTS,
        set_enable_performance_insights,
        desired.enable_performance_insights
    );
    when_changed!(MONITORING_INTERVAL, set_monitoring_interval, desired.monitoring_interval);
    when_changed!(MONITORING_ROLE_ARN, set_monitoring_role_arn, desired.monitoring_role_arn.clone());
    when_changed!(
        CA_CERTIFICATE_IDENTIFIER,
        set_ca_certificate_identifier,
        desired.ca_certificate_identifier.clone()
    );
    when_changed!(NETWORK_TYPE, set_network_type, desired.network_type.clone());
    when_changed!(LICENSE_MODEL, set_license_model, desired.license_model.clone());
    // The master password is write-only, so no read reports one to compare: a model that
    // states one asks for it to be set.
    if desired.master_user_password.is_some() {
        request = request.set_master_user_password(desired.master_user_password.clone());
        modifies = true;
    }
    if changed(ENABLE_CLOUDWATCH_LOGS_EXPORTS) {
        let held_exports: Vec<String> = instance.enabled_cloudwatch_logs_exports.clone().unwrap_or_default();
        let wanted = desired.enable_cloudwatch_logs_exports.clone().unwrap_or_default();
        request = request.cloudwatch_logs_export_configuration(
            ::aws_sdk_rds::types::CloudwatchLogsExportConfiguration::builder()
                .set_enable_log_types(Some(
                    wanted.iter().filter(|kind| !held_exports.contains(kind)).cloned().collect(),
                ))
                .set_disable_log_types(Some(
                    held_exports.iter().filter(|kind| !wanted.contains(kind)).cloned().collect(),
                ))
                .build(),
        );
        modifies = true;
    }
    if modifies {
        request
            .set_allow_major_version_upgrade(desired.allow_major_version_upgrade)
            .send()
            .await
            .map_err(|error| refusal_of(error, Call::Change))?;
    }
    apply_tags(&client, &instance, &desired.tags).await
}

/// Bring the DB instance's tag set to `desired`: the keys it holds that `desired` does not are
/// removed, and the pairs `desired` holds that it does not are written.
async fn apply_tags(
    client: &::aws_sdk_rds::Client,
    instance: &::aws_sdk_rds::types::DbInstance,
    desired: &[(String, String)],
) -> Result<(), Refusal> {
    let held_tags = tag_map(instance);
    let desired: BTreeMap<String, String> = desired.iter().cloned().collect();
    if held_tags == desired {
        return Ok(());
    }
    let Some(arn) = instance.db_instance_arn.clone() else {
        return Err(Refusal::rejected(format!(
            "Amazon RDS reported no {DB_INSTANCE_ARN} to change the tags of"
        )));
    };
    let removed: Vec<String> = held_tags
        .keys()
        .filter(|key| !desired.contains_key(*key))
        .cloned()
        .collect();
    if !removed.is_empty() {
        client
            .remove_tags_from_resource()
            .resource_name(&arn)
            .set_tag_keys(Some(removed))
            .send()
            .await
            .map_err(|error| refusal_of(error, Call::Change))?;
    }
    let written: Vec<(String, String)> = desired
        .iter()
        .filter(|(key, value)| held_tags.get(*key) != Some(*value))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if !written.is_empty() {
        client
            .add_tags_to_resource()
            .resource_name(&arn)
            .set_tags(rds_tags(&written))
            .send()
            .await
            .map_err(|error| refusal_of(error, Call::Change))?;
    }
    Ok(())
}

/// Delete the DB instance `identifier` names in `region`.
///
/// A final snapshot is something a STACK asks for (a `Snapshot` deletion policy), which no
/// resource operation request of this service carries, so the DB instance is deleted without
/// one — as the type's delete handler does when no snapshot was requested.
pub async fn delete(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
) -> Result<(), Refusal> {
    in_process_rds(ctx, region)
        .delete_db_instance()
        .db_instance_identifier(identifier)
        .skip_final_snapshot(true)
        .send()
        .await
        .map_err(|error| refusal_of(error, Call::Change))
        .map(|_| ())
}

/// Where Amazon RDS's own lifecycle for the DB instance `identifier` names has got to, for a
/// request that is following it.
///
/// A create or a modification is carried out once that service reports the DB instance
/// `available` with no modification still pending, and a delete once it holds no DB instance
/// under the identifier at all. A DB instance that settles in any other status — `failed`,
/// `incompatible-parameters`, `storage-full` — is one the operation did not ask for, which
/// fails the request in that service's own terms.
pub async fn progress(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
    operation: &str,
) -> Progress {
    let client = in_process_rds(ctx, region);
    let reported = held(&client, identifier).await;
    if operation == crate::state::OPERATION_DELETE {
        return match reported {
            Some(_) => Progress::Running,
            None => Progress::Settled(None),
        };
    }
    let Some(instance) = reported else {
        return Progress::Failed(Refusal::NotFound);
    };
    let status = instance.db_instance_status.clone().unwrap_or_default();
    let pending = instance
        .pending_modified_values
        .as_ref()
        .is_some_and(|pending| *pending != ::aws_sdk_rds::types::PendingModifiedValues::builder().build());
    if status == AVAILABLE && !pending {
        return Progress::Settled(Some(model(&instance)));
    }
    if status == AVAILABLE || TRANSITIONAL_STATUSES.contains(&status.as_str()) {
        return Progress::Running;
    }
    Progress::Failed(Refusal::rejected(format!(
        "Amazon RDS reports the DB instance in status {status:?}"
    )))
}

/// The tag set a DB instance reports, in key order.
fn tag_map(instance: &::aws_sdk_rds::types::DbInstance) -> BTreeMap<String, String> {
    instance
        .tag_list
        .iter()
        .flatten()
        .filter_map(|tag| Some((tag.key.clone()?, tag.value.clone().unwrap_or_default())))
        .collect()
}

/// A tag set as the `Tag` list Amazon RDS's calls take — `None` for an empty one.
fn rds_tags(tags: &[(String, String)]) -> Option<Vec<::aws_sdk_rds::types::Tag>> {
    (!tags.is_empty()).then(|| {
        tags.iter()
            .map(|(key, value)| {
                ::aws_sdk_rds::types::Tag::builder()
                    .key(key)
                    .value(value)
                    .build()
            })
            .collect()
    })
}

/// One DB instance as the resource model this service reports: the schema properties the read
/// ANSWERS, in the schema's own forms, and only those the DB instance HAS — a property the read
/// carries nothing for, or an empty list, is absent rather than reported empty.
fn model(instance: &::aws_sdk_rds::types::DbInstance) -> Value {
    let mut model = Map::new();
    let mut put_text = |property: &str, value: Option<String>| {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            model.insert(property.to_string(), Value::from(value));
        }
    };
    put_text(IDENTIFIER_PROPERTY, instance.db_instance_identifier.clone());
    put_text(DB_INSTANCE_ARN, instance.db_instance_arn.clone());
    put_text(DB_INSTANCE_CLASS, instance.db_instance_class.clone());
    put_text(DB_INSTANCE_STATUS, instance.db_instance_status.clone());
    put_text(ENGINE, instance.engine.clone());
    put_text(ENGINE_VERSION, instance.engine_version.clone());
    put_text(MASTER_USERNAME, instance.master_username.clone());
    put_text(DB_NAME, instance.db_name.clone());
    put_text(ALLOCATED_STORAGE, instance.allocated_storage.map(|size| size.to_string()));
    put_text(STORAGE_TYPE, instance.storage_type.clone());
    put_text(KMS_KEY_ID, instance.kms_key_id.clone());
    put_text(AVAILABILITY_ZONE, instance.availability_zone.clone());
    put_text(SECONDARY_AVAILABILITY_ZONE, instance.secondary_availability_zone.clone());
    put_text(
        DB_SUBNET_GROUP_NAME,
        instance
            .db_subnet_group
            .as_ref()
            .and_then(|group| group.db_subnet_group_name.clone()),
    );
    put_text(
        DB_PARAMETER_GROUP_NAME,
        instance
            .db_parameter_groups
            .iter()
            .flatten()
            .find_map(|group| group.db_parameter_group_name.clone()),
    );
    put_text(
        OPTION_GROUP_NAME,
        instance
            .option_group_memberships
            .iter()
            .flatten()
            .find_map(|group| group.option_group_name.clone()),
    );
    put_text(PREFERRED_BACKUP_WINDOW, instance.preferred_backup_window.clone());
    put_text(PREFERRED_MAINTENANCE_WINDOW, instance.preferred_maintenance_window.clone());
    put_text(LICENSE_MODEL, instance.license_model.clone());
    put_text(CA_CERTIFICATE_IDENTIFIER, instance.ca_certificate_identifier.clone());
    put_text(DBI_RESOURCE_ID, instance.dbi_resource_id.clone());
    put_text(MONITORING_ROLE_ARN, instance.monitoring_role_arn.clone());
    put_text(NETWORK_TYPE, instance.network_type.clone());
    put_text(DB_CLUSTER_IDENTIFIER, instance.db_cluster_identifier.clone());
    put_text(
        INSTANCE_CREATE_TIME,
        instance.instance_create_time.as_ref().map(date_time),
    );
    put_text(
        LATEST_RESTORABLE_TIME,
        instance.latest_restorable_time.as_ref().map(date_time),
    );
    let port = instance
        .endpoint
        .as_ref()
        .and_then(|endpoint| endpoint.port)
        .or(instance.db_instance_port.filter(|port| *port != 0));
    put_text(PORT, port.map(|port| port.to_string()));
    for (property, value) in [
        (BACKUP_RETENTION_PERIOD, instance.backup_retention_period),
        (IOPS, instance.iops),
        (STORAGE_THROUGHPUT, instance.storage_throughput.filter(|throughput| *throughput != 0)),
        (MAX_ALLOCATED_STORAGE, instance.max_allocated_storage),
        (MONITORING_INTERVAL, instance.monitoring_interval),
    ] {
        if let Some(value) = value {
            model.insert(property.to_string(), Value::from(value));
        }
    }
    for (property, value) in [
        (MULTI_AZ, instance.multi_az),
        (PUBLICLY_ACCESSIBLE, instance.publicly_accessible),
        (STORAGE_ENCRYPTED, instance.storage_encrypted),
        (AUTO_MINOR_VERSION_UPGRADE, instance.auto_minor_version_upgrade),
        (COPY_TAGS_TO_SNAPSHOT, instance.copy_tags_to_snapshot),
        (DELETION_PROTECTION, instance.deletion_protection),
        (
            ENABLE_IAM_DATABASE_AUTHENTICATION,
            instance.iam_database_authentication_enabled,
        ),
        (ENABLE_PERFORMANCE_INSIGHTS, instance.performance_insights_enabled),
    ] {
        if let Some(value) = value {
            model.insert(property.to_string(), Value::from(value));
        }
    }
    for (property, values) in [
        (
            VPC_SECURITY_GROUPS,
            instance
                .vpc_security_groups
                .iter()
                .flatten()
                .filter_map(|group| group.vpc_security_group_id.clone())
                .collect::<Vec<_>>(),
        ),
        (
            ENABLE_CLOUDWATCH_LOGS_EXPORTS,
            instance.enabled_cloudwatch_logs_exports.clone().unwrap_or_default(),
        ),
        (
            READ_REPLICA_DB_INSTANCE_IDENTIFIERS,
            instance.read_replica_db_instance_identifiers.clone().unwrap_or_default(),
        ),
    ] {
        if !values.is_empty() {
            model.insert(
                property.to_string(),
                Value::Array(values.into_iter().map(Value::from).collect()),
            );
        }
    }
    if let Some(endpoint) = &instance.endpoint {
        let mut rendered = Map::new();
        if let Some(address) = &endpoint.address {
            rendered.insert(ENDPOINT_ADDRESS.to_string(), Value::from(address.clone()));
        }
        if let Some(port) = endpoint.port {
            rendered.insert(ENDPOINT_PORT.to_string(), Value::from(port.to_string()));
        }
        if let Some(zone) = &endpoint.hosted_zone_id {
            rendered.insert(ENDPOINT_HOSTED_ZONE_ID.to_string(), Value::from(zone.clone()));
        }
        model.insert(ENDPOINT.to_string(), Value::Object(rendered));
    }
    if let Some(details) = &instance.certificate_details {
        let mut rendered = Map::new();
        if let Some(authority) = &details.ca_identifier {
            rendered.insert(CA_IDENTIFIER.to_string(), Value::from(authority.clone()));
        }
        if let Some(valid_till) = &details.valid_till {
            rendered.insert(VALID_TILL.to_string(), Value::from(date_time(valid_till)));
        }
        model.insert(CERTIFICATE_DETAILS.to_string(), Value::Object(rendered));
    }
    let tags = tag_map(instance);
    if !tags.is_empty() {
        model.insert(
            TAGS.to_string(),
            Value::Array(
                tags.into_iter()
                    .map(|(key, value)| {
                        Value::Object(Map::from_iter([
                            (TAG_KEY.to_string(), Value::from(key)),
                            (TAG_VALUE.to_string(), Value::from(value)),
                        ]))
                    })
                    .collect(),
            ),
        );
    }
    Value::Object(model)
}

/// An instant as the `date-time` text the type's schema declares it as.
fn date_time(instant: &::aws_smithy_types::DateTime) -> String {
    instant
        .fmt(::aws_smithy_types::date_time::Format::DateTime)
        .unwrap_or_default()
}

/// What a resource model asks a DB instance to be: the members Amazon RDS's own calls take,
/// each read off the model's properties.
#[derive(Debug, Default)]
struct DesiredInstance {
    identifier: Option<String>,
    db_instance_class: Option<String>,
    engine: Option<String>,
    engine_version: Option<String>,
    master_username: Option<String>,
    master_user_password: Option<String>,
    db_name: Option<String>,
    allocated_storage: Option<i32>,
    max_allocated_storage: Option<i32>,
    storage_type: Option<String>,
    iops: Option<i32>,
    storage_throughput: Option<i32>,
    storage_encrypted: Option<bool>,
    kms_key_id: Option<String>,
    availability_zone: Option<String>,
    multi_az: Option<bool>,
    publicly_accessible: Option<bool>,
    port: Option<i32>,
    db_subnet_group_name: Option<String>,
    vpc_security_groups: Option<Vec<String>>,
    db_parameter_group_name: Option<String>,
    option_group_name: Option<String>,
    backup_retention_period: Option<i32>,
    preferred_backup_window: Option<String>,
    preferred_maintenance_window: Option<String>,
    auto_minor_version_upgrade: Option<bool>,
    copy_tags_to_snapshot: Option<bool>,
    deletion_protection: Option<bool>,
    enable_iam_database_authentication: Option<bool>,
    enable_performance_insights: Option<bool>,
    monitoring_interval: Option<i32>,
    monitoring_role_arn: Option<String>,
    license_model: Option<String>,
    ca_certificate_identifier: Option<String>,
    enable_cloudwatch_logs_exports: Option<Vec<String>>,
    network_type: Option<String>,
    db_cluster_identifier: Option<String>,
    allow_major_version_upgrade: Option<bool>,
    tags: Vec<(String, String)>,
}

impl DesiredInstance {
    /// Read `properties` as the model of a DB instance — or state why Amazon RDS would not take
    /// it.
    ///
    /// `held` is the model the DB instance ALREADY reports, for a model applied to one that
    /// exists, and `None` for one that describes a DB instance to create. The type's read-only
    /// properties are the owning service's to compute, and the properties this handler does not
    /// apply ([`NOT_APPLIED`]) are ones it reports nothing for: a model may carry either only
    /// with the value the DB instance already reports, and a create may carry neither at all.
    ///
    /// A model applied to a DB instance that exists may also not DROP a property the DB
    /// instance reports: `ModifyDBInstance` changes the members it is given and leaves the
    /// others as they are, so a model without one asks for a removal no call here carries out.
    fn read(properties: &Value, held: Option<&Value>) -> Result<Self, Refusal> {
        let Some(model) = properties.as_object() else {
            return Err(Refusal::invalid(format!(
                "{TYPE_NAME} requires a resource model of its properties"
            )));
        };
        let mut desired = Self::default();
        let computed = read_only_properties();
        for (property, value) in model {
            // A model applied to a DB instance that exists is the one a READ reported, with the
            // patch applied: a patch naming a read-only property is refused before any handler
            // is asked, so a read-only value here is the read's own — and several of them move
            // on their own (`LatestRestorableTime`, `DBInstanceStatus`), so it is not compared
            // with the value the DB instance reports by the time the work is carried out.
            if held.is_some() && computed.contains(property) {
                continue;
            }
            if computed.contains(property) || NOT_APPLIED.contains(&property.as_str()) {
                if held.and_then(|held| held.get(property)) != Some(value) {
                    let reason = if computed.contains(property) {
                        format!("{property} is a read-only property of {TYPE_NAME}")
                    } else {
                        format!(
                            "{property} is a property of {TYPE_NAME} this emulator's handler \
                             does not apply"
                        )
                    };
                    return Err(Refusal::invalid(reason));
                }
                continue;
            }
            match property.as_str() {
                IDENTIFIER_PROPERTY => desired.identifier = Some(text(property, value)?),
                DB_INSTANCE_CLASS => desired.db_instance_class = Some(text(property, value)?),
                ENGINE => desired.engine = Some(text(property, value)?),
                ENGINE_VERSION => desired.engine_version = Some(text(property, value)?),
                MASTER_USERNAME => desired.master_username = Some(text(property, value)?),
                MASTER_USER_PASSWORD => {
                    desired.master_user_password = Some(text(property, value)?);
                }
                DB_NAME => desired.db_name = Some(text(property, value)?),
                ALLOCATED_STORAGE => desired.allocated_storage = Some(number_text(property, value)?),
                MAX_ALLOCATED_STORAGE => {
                    desired.max_allocated_storage = Some(count(property, value)?);
                }
                STORAGE_TYPE => desired.storage_type = Some(text(property, value)?),
                IOPS => desired.iops = Some(count(property, value)?),
                STORAGE_THROUGHPUT => desired.storage_throughput = Some(count(property, value)?),
                STORAGE_ENCRYPTED => desired.storage_encrypted = Some(flag(property, value)?),
                KMS_KEY_ID => desired.kms_key_id = Some(text(property, value)?),
                AVAILABILITY_ZONE => desired.availability_zone = Some(text(property, value)?),
                MULTI_AZ => desired.multi_az = Some(flag(property, value)?),
                PUBLICLY_ACCESSIBLE => desired.publicly_accessible = Some(flag(property, value)?),
                PORT => desired.port = Some(number_text(property, value)?),
                DB_SUBNET_GROUP_NAME => {
                    desired.db_subnet_group_name = Some(text(property, value)?);
                }
                VPC_SECURITY_GROUPS => {
                    desired.vpc_security_groups = Some(text_list(property, value)?);
                }
                DB_PARAMETER_GROUP_NAME => {
                    desired.db_parameter_group_name = Some(text(property, value)?);
                }
                OPTION_GROUP_NAME => desired.option_group_name = Some(text(property, value)?),
                BACKUP_RETENTION_PERIOD => {
                    desired.backup_retention_period = Some(count(property, value)?);
                }
                PREFERRED_BACKUP_WINDOW => {
                    desired.preferred_backup_window = Some(text(property, value)?);
                }
                PREFERRED_MAINTENANCE_WINDOW => {
                    desired.preferred_maintenance_window = Some(text(property, value)?);
                }
                AUTO_MINOR_VERSION_UPGRADE => {
                    desired.auto_minor_version_upgrade = Some(flag(property, value)?);
                }
                COPY_TAGS_TO_SNAPSHOT => {
                    desired.copy_tags_to_snapshot = Some(flag(property, value)?);
                }
                DELETION_PROTECTION => desired.deletion_protection = Some(flag(property, value)?),
                ENABLE_IAM_DATABASE_AUTHENTICATION => {
                    desired.enable_iam_database_authentication = Some(flag(property, value)?);
                }
                ENABLE_PERFORMANCE_INSIGHTS => {
                    desired.enable_performance_insights = Some(flag(property, value)?);
                }
                MONITORING_INTERVAL => desired.monitoring_interval = Some(count(property, value)?),
                MONITORING_ROLE_ARN => desired.monitoring_role_arn = Some(text(property, value)?),
                LICENSE_MODEL => desired.license_model = Some(text(property, value)?),
                CA_CERTIFICATE_IDENTIFIER => {
                    desired.ca_certificate_identifier = Some(text(property, value)?);
                }
                ENABLE_CLOUDWATCH_LOGS_EXPORTS => {
                    desired.enable_cloudwatch_logs_exports = Some(text_list(property, value)?);
                }
                NETWORK_TYPE => desired.network_type = Some(text(property, value)?),
                DB_CLUSTER_IDENTIFIER => {
                    desired.db_cluster_identifier = Some(text(property, value)?);
                }
                ALLOW_MAJOR_VERSION_UPGRADE => {
                    desired.allow_major_version_upgrade = Some(flag(property, value)?);
                }
                // Every modification this handler makes is applied immediately, so a model may
                // ask for nothing else.
                APPLY_IMMEDIATELY => {
                    if !flag(property, value)? {
                        return Err(Refusal::invalid(format!(
                            "{property} of {TYPE_NAME} other than true is something this \
                             emulator's handler does not apply"
                        )));
                    }
                }
                TAGS => desired.tags = tag_entries(value)?,
                other => {
                    return Err(Refusal::invalid(format!(
                        "{other} is not a property of {TYPE_NAME}"
                    )));
                }
            }
        }
        if let Some(held) = held.and_then(Value::as_object) {
            for property in held.keys() {
                if property != TAGS && !computed.contains(property) && !model.contains_key(property)
                {
                    return Err(Refusal::invalid(format!(
                        "{property} of a {TYPE_NAME} that exists can be changed but not removed \
                         by this emulator's handler"
                    )));
                }
            }
        }
        Ok(desired)
    }
}

/// A count the type's schema declares as TEXT (`AllocatedStorage`, `Port`) — or why `value` is
/// not one. A number is taken as well, since it states the same count.
fn number_text(property: &str, value: &Value) -> Result<i32, Refusal> {
    let parsed = match value {
        Value::String(text) => text.trim().parse::<i32>().ok(),
        Value::Number(number) => number.as_i64().and_then(|number| i32::try_from(number).ok()),
        _ => None,
    };
    parsed.ok_or_else(|| Refusal::invalid(format!("{property} must be a whole number")))
}

/// Which call a refusal came back from, which decides what a not-found means: for a create, a
/// resource the model NAMES (a subnet group, a parameter group) not being there, which is a
/// fault in the model; for any other call, the DB instance itself not being there.
#[derive(Debug, Clone, Copy)]
enum Call {
    Create,
    Change,
}

/// A call Amazon RDS refused, as the refusal this service reports: the error code that service
/// NAMED decides which handler verdict the resource operation request fails with, and the
/// message it worded is the diagnostic, passed on rather than re-worded.
fn refusal_of<E>(
    error: ::aws_smithy_runtime_api::client::result::SdkError<
        E,
        ::aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
    call: Call,
) -> Refusal
where
    ::aws_smithy_runtime_api::client::result::SdkError<
        E,
        ::aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >: ::aws_smithy_types::error::metadata::ProvideErrorMetadata + ::std::fmt::Display,
{
    let (code, detail) = answered_error(error);
    let code = code.trim_end_matches("Fault");
    match (code, call) {
        ("DBInstanceNotFound", Call::Change) => Refusal::NotFound,
        ("DBInstanceAlreadyExists", _) => Refusal::already_exists(detail),
        ("InstanceQuotaExceeded" | "StorageQuotaExceeded" | "InsufficientDBInstanceCapacity", _) => {
            Refusal::at_capacity(detail)
        }
        ("InvalidDBInstanceState", _) => Refusal::rejected(detail),
        (code, _) if code.starts_with("Invalid") || code.ends_with("NotFound") => {
            Refusal::invalid(detail)
        }
        _ => Refusal::rejected(detail),
    }
}

/// An Amazon RDS client whose transport is the framework's IN-PROCESS callback into this same
/// emulator — the one way this crate reaches the service that owns this type.
///
/// The callback is the framework's documented seam for calling another emulated service: it
/// dispatches to the service mounted beside this one INSIDE this process. No socket is opened,
/// no host name is resolved, nothing outside this process is reachable through it, and nothing a
/// request carries can steer it elsewhere — the endpoint URL exists because the SDK requires
/// one, and the only part of it a caller contributes is the Region token its own credential
/// scope named, which `crate::state::request_region` has already narrowed to the characters a
/// Region name is made of. The credentials are the emulator's own; the caller's `Authorization`
/// header is never forwarded.
fn in_process_rds(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
) -> ::aws_sdk_rds::Client {
    let config = ::aws_sdk_rds::Config::builder()
        .behavior_version(::aws_sdk_rds::config::BehaviorVersion::latest())
        .region(::aws_sdk_rds::config::Region::new(region.to_string()))
        .endpoint_url(format!("https://rds.{region}.amazonaws.com"))
        .credentials_provider(ctx.callback().aws_credentials_provider())
        .http_client(ctx.callback().http_client())
        // The transport is in-process: nothing to retry, time out or watch for a stalled
        // stream, and each would need a sleep implementation this client is not given.
        .retry_config(::aws_sdk_rds::config::retry::RetryConfig::disabled())
        .timeout_config(::aws_sdk_rds::config::timeout::TimeoutConfig::disabled())
        .identity_cache(::aws_sdk_rds::config::IdentityCache::no_cache())
        .stalled_stream_protection(::aws_sdk_rds::config::StalledStreamProtectionConfig::disabled())
        .build();
    ::aws_sdk_rds::Client::from_conf(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model of a DB instance that this reader takes, as the rows below vary it.
    fn instance_model() -> Value {
        ::serde_json::json!({
            IDENTIFIER_PROPERTY: "a-db",
            DB_INSTANCE_CLASS: "db.t3.micro",
            ENGINE: "postgres",
            MASTER_USERNAME: "admin1",
            MASTER_USER_PASSWORD: "a-long-password",
            ALLOCATED_STORAGE: "20",
        })
    }

    /// The counts the schema declares as text are taken as text and as numbers, and refused
    /// as anything else.
    #[test]
    fn a_count_the_schema_declares_as_text_is_read_either_way() {
        for (value, expected) in [
            (::serde_json::json!("20"), Ok(20)),
            (::serde_json::json!(20), Ok(20)),
            (
                ::serde_json::json!("twenty"),
                Err(Refusal::invalid(format!("{ALLOCATED_STORAGE} must be a whole number"))),
            ),
            (
                ::serde_json::json!(true),
                Err(Refusal::invalid(format!("{ALLOCATED_STORAGE} must be a whole number"))),
            ),
        ] {
            assert_eq!(number_text(ALLOCATED_STORAGE, &value), expected, "value {value:?}");
        }
    }

    /// A create naming a read-only property, an undeclared one, or one this handler does not
    /// apply is refused with the reason that applies.
    #[test]
    fn a_create_is_refused_what_this_handler_does_not_take() {
        for (property, expected) in [
            (DB_INSTANCE_ARN, format!("{DB_INSTANCE_ARN} is a read-only property of {TYPE_NAME}")),
            ("Nope", format!("Nope is not a property of {TYPE_NAME}")),
            (
                "SourceDBInstanceIdentifier",
                format!(
                    "SourceDBInstanceIdentifier is a property of {TYPE_NAME} this emulator's \
                     handler does not apply"
                ),
            ),
        ] {
            let mut model = instance_model();
            model[property] = ::serde_json::json!("anything");
            assert_eq!(
                DesiredInstance::read(&model, None).err(),
                Some(Refusal::invalid(expected)),
                "property {property:?}"
            );
        }
        let mut deferred = instance_model();
        deferred[APPLY_IMMEDIATELY] = ::serde_json::json!(false);
        assert!(DesiredInstance::read(&deferred, None).is_err());
        deferred[APPLY_IMMEDIATELY] = ::serde_json::json!(true);
        assert!(DesiredInstance::read(&deferred, None).is_ok());
    }

    /// A model applied to a DB instance that exists may carry what the read reported — read-only
    /// values that have moved on since included — and may not drop a property the DB instance
    /// reports.
    #[test]
    fn an_update_takes_what_the_read_reported_and_drops_nothing() {
        let held = ::serde_json::json!({
            IDENTIFIER_PROPERTY: "a-db",
            DB_INSTANCE_ARN: "arn:aws:rds:us-east-1:000000000000:db:a-db",
            DB_INSTANCE_CLASS: "db.t3.micro",
            ENGINE: "postgres",
            ALLOCATED_STORAGE: "20",
            LATEST_RESTORABLE_TIME: "2026-01-01T00:05:00Z",
        });
        let mut desired = held.clone();
        desired[ALLOCATED_STORAGE] = ::serde_json::json!("30");
        desired[LATEST_RESTORABLE_TIME] = ::serde_json::json!("2026-01-01T00:00:00Z");
        let read = DesiredInstance::read(&desired, Some(&held)).expect("a round-tripped model");
        assert_eq!(read.allocated_storage, Some(30));
        let mut dropped = held.clone();
        dropped.as_object_mut().expect("an object").remove(DB_INSTANCE_CLASS);
        assert_eq!(
            DesiredInstance::read(&dropped, Some(&held)).err(),
            Some(Refusal::invalid(format!(
                "{DB_INSTANCE_CLASS} of a {TYPE_NAME} that exists can be changed but not removed \
                 by this emulator's handler"
            )))
        );
    }

    /// The identifier a model naming none is created under is one Amazon RDS takes: at most 63
    /// lower-case letters, digits and hyphens, starting with a letter, and fresh each time.
    #[test]
    fn a_generated_identifier_is_a_valid_db_instance_identifier() {
        let identifier = generated_identifier();
        assert!(identifier.len() <= 63, "{identifier:?}");
        assert!(identifier.starts_with(|c: char| c.is_ascii_lowercase()), "{identifier:?}");
        assert!(
            identifier.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{identifier:?}"
        );
        assert_ne!(identifier, generated_identifier(), "expected a fresh identifier each time");
    }
}
