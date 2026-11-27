// SPDX-License-Identifier: CC0-1.0

//! Amazon EFS is a regional service: a file system, and the mount targets and access points
//! of it, are resources of exactly ONE Region — the Region the request that created them was
//! signed for — so a request signed for another Region neither sees them in a report nor
//! names them by id. An id of another Region's resource is refused with the very error and
//! sentence an id no resource ever carried is refused with.
//!
//! Every case drives ONE emulator (one engine, one account) through two or three regional
//! endpoints ([`Emulator::in_other_region`]), which is what a client holding SDK clients for
//! several Regions does.

use serde_json::{json, Value};
use service_com_amazonaws_efs_magnolioapiservice_v20150201::state;

use super::harness::{policy_document, settle, Emulator, Reply};

const HOME: &str = "us-east-1";
const OTHER: &str = "us-west-2";
const THIRD: &str = "eu-west-1";

/// A file system id of the modelled form (`^fs-[0-9a-f]{8,40}$`) no file system carries.
const UNKNOWN_FILE_SYSTEM: &str = "fs-00000000deadbeef";

/// Every operation addressed by a file system id, as `(operation, method, path, body)`,
/// naming `file_system_id` — and, for CreateMountTarget, the subnet `subnet_id`.
fn calls_naming(
    file_system_id: &str,
    subnet_id: &str,
) -> Vec<(&'static str, &'static str, String, Option<Value>)> {
    let id = file_system_id;
    vec![
        ("UpdateFileSystem", "PUT", format!("/2015-02-01/file-systems/{id}"), Some(json!({ "ThroughputMode": "elastic" }))),
        ("PutFileSystemPolicy", "PUT", format!("/2015-02-01/file-systems/{id}/policy"), Some(json!({
            "Policy": policy_document(json!({
                "Effect": "Allow",
                "Principal": { "AWS": "*" },
                "Action": "elasticfilesystem:ClientMount",
            })).to_string(),
        }))),
        ("DescribeFileSystemPolicy", "GET", format!("/2015-02-01/file-systems/{id}/policy"), None),
        ("DeleteFileSystemPolicy", "DELETE", format!("/2015-02-01/file-systems/{id}/policy"), None),
        ("PutBackupPolicy", "PUT", format!("/2015-02-01/file-systems/{id}/backup-policy"), Some(json!({ "BackupPolicy": { "Status": "ENABLED" } }))),
        ("DescribeBackupPolicy", "GET", format!("/2015-02-01/file-systems/{id}/backup-policy"), None),
        ("PutLifecycleConfiguration", "PUT", format!("/2015-02-01/file-systems/{id}/lifecycle-configuration"), Some(json!({ "LifecyclePolicies": [] }))),
        ("DescribeLifecycleConfiguration", "GET", format!("/2015-02-01/file-systems/{id}/lifecycle-configuration"), None),
        ("UpdateFileSystemProtection", "PUT", format!("/2015-02-01/file-systems/{id}/protection"), Some(json!({ "ReplicationOverwriteProtection": "DISABLED" }))),
        ("CreateReplicationConfiguration", "POST", format!("/2015-02-01/file-systems/{id}/replication-configuration"), Some(json!({ "Destinations": [{}] }))),
        ("TagResource", "POST", format!("/2015-02-01/resource-tags/{id}"), Some(json!({ "Tags": [{ "Key": "team", "Value": "a" }] }))),
        ("ListTagsForResource", "GET", format!("/2015-02-01/resource-tags/{id}"), None),
        ("DescribeTags", "GET", format!("/2015-02-01/tags/{id}"), None),
        ("CreateAccessPoint", "POST", "/2015-02-01/access-points".to_string(), Some(json!({ "ClientToken": format!("ap-{id}"), "FileSystemId": id }))),
        ("CreateMountTarget", "POST", "/2015-02-01/mount-targets".to_string(), Some(json!({ "FileSystemId": id, "SubnetId": subnet_id }))),
        ("DeleteFileSystem", "DELETE", format!("/2015-02-01/file-systems/{id}"), None),
    ]
}

/// The ids `DescribeFileSystems` reported, in order.
fn file_system_ids(reply: &Reply) -> Vec<String> {
    reply.get("FileSystems")
        .as_array()
        .map(|listed| {
            listed
                .iter()
                .filter_map(|file_system| file_system["FileSystemId"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The ids under `member` of a listing reply, in order.
fn ids_under(reply: &Reply, list: &str, member: &str) -> Vec<String> {
    reply.get(list)
        .as_array()
        .map(|listed| {
            listed
                .iter()
                .filter_map(|item| item[member].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Assert `reply` is the 404 `error_type` refusal carrying `message`.
fn assert_not_found(case: &str, reply: &Reply, error_type: &str, message: &str) {
    assert_eq!(
        reply.status, 404,
        "{case}: expected 404, got {} {:?}",
        reply.status, reply.body
    );
    assert_eq!(
        reply.error_type.as_deref(),
        Some(error_type),
        "{case}: expected {error_type}, got {:?} {:?}",
        reply.error_type,
        reply.body
    );
    assert_eq!(
        reply.string("Message"),
        message,
        "{case}: expected the not-found sentence an unknown id gets, got {:?}",
        reply.get("Message")
    );
}

/// A file system created in one Region is not listed in another — unfiltered, by its id or
/// by its CreationToken — and every operation that names it by id from another Region is
/// refused `FileSystemNotFound`, leaving it untouched in its own Region.
#[tokio::test]
async fn a_file_system_is_seen_and_named_only_in_its_own_region() {
    let home = Emulator::new();
    let other = home.in_other_region(OTHER);
    let id = home.available_file_system("scoped-token").await;
    let arn = format!(
        "arn:aws:elasticfilesystem:{HOME}:{}:file-system/{id}",
        ::engine::emulator_account_id()
    );

    // The reports of another Region do not hold it, in any form.
    let listed = other.describe_file_systems("").await;
    assert_eq!(listed.status, 200, "unfiltered DescribeFileSystems in {OTHER}: {:?}", listed.body);
    assert!(
        !file_system_ids(&listed).contains(&id),
        "unfiltered DescribeFileSystems in {OTHER} listed {HOME}'s {id}: {:?}",
        listed.body
    );
    let by_token = other.describe_file_systems("CreationToken=scoped-token").await;
    assert_eq!(
        file_system_ids(&by_token),
        Vec::<String>::new(),
        "DescribeFileSystems(CreationToken) in {OTHER} selected {HOME}'s file system: {:?}",
        by_token.body
    );
    let not_found = state::file_system_not_found_message(&id);
    for selector in [format!("FileSystemId={id}"), format!("FileSystemId={}", urlencode(&arn))] {
        let reply = other.describe_file_systems(&selector).await;
        assert_not_found(
            &format!("DescribeFileSystems({selector}) in {OTHER}"),
            &reply,
            "FileSystemNotFound",
            &not_found,
        );
    }

    // Every operation addressed by the file system's id, sent from the other Region, is
    // refused exactly as the same call naming an id no file system ever carried is: the
    // same status, the same error and the same sentence (each operation words its own).
    let subnet = other.account_subnet(0).await;
    let real = calls_naming(&id, &subnet.subnet_id);
    let never = calls_naming(UNKNOWN_FILE_SYSTEM, &subnet.subnet_id);
    for ((operation, method, path, body), (_, unknown_method, unknown_path, unknown_body)) in
        real.into_iter().zip(never)
    {
        let case = format!("{operation} of {HOME}'s file system from {OTHER}");
        let reply = other.send(method, &path, body).await;
        let unknown = other.send(unknown_method, &unknown_path, unknown_body).await;
        assert_eq!(reply.status, 404, "{case}: expected 404, got {} {:?}", reply.status, reply.body);
        assert_eq!(
            reply.error_type.as_deref(),
            Some("FileSystemNotFound"),
            "{case}: expected FileSystemNotFound, got {:?} {:?}",
            reply.error_type,
            reply.body
        );
        assert_eq!(
            (reply.status, reply.error_type.clone()),
            (unknown.status, unknown.error_type.clone()),
            "{case}: refused unlike an unknown id ({:?})",
            unknown.body
        );
        assert_eq!(
            reply.string("Message"),
            unknown.string("Message").replace(UNKNOWN_FILE_SYSTEM, &id),
            "{case}: expected the sentence an unknown id gets"
        );
    }

    // None of those calls reached it: in its own Region it is still there, as it was.
    let held = home.describe_file_systems(&format!("FileSystemId={id}")).await;
    assert_eq!(held.status, 200, "{HOME} must still hold {id}: {:?}", held.body);
    let described = &held.get("FileSystems")[0];
    assert_eq!(described["LifeCycleState"], "available", "{id} was changed from {OTHER}: {described:?}");
    assert_eq!(described["ThroughputMode"], "bursting", "{id} was updated from {OTHER}: {described:?}");
    assert_eq!(described["NumberOfMountTargets"], 0, "{id} gained a mount target from {OTHER}: {described:?}");
    let tags = home.send("GET", &format!("/2015-02-01/resource-tags/{id}"), None).await;
    assert_eq!(tags.get("Tags"), &json!([]), "{id} was tagged from {OTHER}: {:?}", tags.body);
    let policy = home.describe_file_system_policy(&id).await;
    assert_eq!(policy.error_type.as_deref(), Some("PolicyNotFound"), "{id} got a policy from {OTHER}: {:?}", policy.body);
}

/// A `CreationToken` is unique within one Region: the same token creates one file system in
/// each Region, and a repeated create in a Region answers with THAT Region's file system.
#[tokio::test]
async fn the_same_creation_token_creates_one_file_system_per_region() {
    let home = Emulator::new();
    let other = home.in_other_region(OTHER);

    let first = home.create_file_system(json!({ "CreationToken": "per-region" })).await;
    assert_eq!(first.status, 201, "create in {HOME}: {:?}", first.body);
    let second = other.create_file_system(json!({ "CreationToken": "per-region" })).await;
    assert_eq!(
        second.status, 201,
        "the token {HOME} used must create a file system in {OTHER} too, got {} {:?}",
        second.status, second.body
    );
    let home_id = first.string("FileSystemId");
    let other_id = second.string("FileSystemId");
    assert_ne!(home_id, other_id, "two Regions' file systems must be two file systems");
    assert_eq!(
        second.string("FileSystemArn"),
        format!(
            "arn:aws:elasticfilesystem:{OTHER}:{}:file-system/{other_id}",
            ::engine::emulator_account_id()
        ),
        "the file system created in {OTHER} is {OTHER}'s"
    );

    for (region, client, own) in [(HOME, &home, &home_id), (OTHER, &other, &other_id)] {
        let again = client.create_file_system(json!({ "CreationToken": "per-region" })).await;
        assert_eq!(again.status, 409, "a repeated create in {region}: {:?}", again.body);
        assert_eq!(again.error_type.as_deref(), Some("FileSystemAlreadyExists"));
        assert_eq!(
            &again.string("FileSystemId"),
            own,
            "a repeated create in {region} must name {region}'s own file system, got {:?}",
            again.body
        );
        let listed = client.describe_file_systems("").await;
        assert_eq!(
            file_system_ids(&listed),
            vec![own.clone()],
            "DescribeFileSystems in {region} must list {region}'s file system alone: {:?}",
            listed.body
        );
    }
}

/// A mount target and an access point are resources of their file system's Region: another
/// Region neither lists them nor names them by id, and an access point's `ClientToken` is
/// unique per Region like a file system's `CreationToken`.
#[tokio::test]
async fn mount_targets_and_access_points_belong_to_their_file_systems_region() {
    let home = Emulator::new();
    let other = home.in_other_region(OTHER);
    let id = home.available_file_system("with-children").await;
    let subnet = home.account_subnet(0).await;
    let mount = home
        .create_mount_target(json!({ "FileSystemId": id, "SubnetId": subnet.subnet_id }))
        .await;
    assert_eq!(mount.status, 200, "CreateMountTarget in {HOME}: {:?}", mount.body);
    let mount_target_id = mount.string("MountTargetId");
    let access = home
        .send(
            "POST",
            "/2015-02-01/access-points",
            Some(json!({ "ClientToken": "shared-client-token", "FileSystemId": id })),
        )
        .await;
    assert_eq!(access.status, 200, "CreateAccessPoint in {HOME}: {:?}", access.body);
    let access_point_id = access.string("AccessPointId");
    // Past the clock-owed `creating` span of both, so their own Region reads them settled.
    settle().await;

    // Mount targets.
    let not_found = state::mount_target_not_found_message(&mount_target_id);
    let by_id = other.describe_mount_targets(&format!("MountTargetId={mount_target_id}")).await;
    assert_not_found("DescribeMountTargets(MountTargetId) from another Region", &by_id, "MountTargetNotFound", &not_found);
    let by_file_system = other.describe_mount_targets(&format!("FileSystemId={id}")).await;
    assert_not_found(
        "DescribeMountTargets(FileSystemId) from another Region",
        &by_file_system,
        "FileSystemNotFound",
        &state::file_system_not_found_message(&id),
    );
    let groups = other.describe_mount_target_security_groups(&mount_target_id).await;
    assert_not_found("DescribeMountTargetSecurityGroups from another Region", &groups, "MountTargetNotFound", &not_found);
    let modify = other
        .modify_mount_target_security_groups(&mount_target_id, json!({ "SecurityGroups": [] }))
        .await;
    assert_not_found("ModifyMountTargetSecurityGroups from another Region", &modify, "MountTargetNotFound", &not_found);
    let deleted = other.delete_mount_target(&mount_target_id).await;
    assert_not_found("DeleteMountTarget from another Region", &deleted, "MountTargetNotFound", &not_found);
    let held = home.describe_mount_targets(&format!("FileSystemId={id}")).await;
    assert_eq!(
        ids_under(&held, "MountTargets", "MountTargetId"),
        vec![mount_target_id.clone()],
        "{HOME} must still hold its mount target: {:?}",
        held.body
    );

    // Access points.
    let not_found = state::access_point_not_found_message(&access_point_id);
    let listed = other.send("GET", "/2015-02-01/access-points", None).await;
    assert_eq!(listed.status, 200, "unfiltered DescribeAccessPoints in {OTHER}: {:?}", listed.body);
    assert_eq!(
        ids_under(&listed, "AccessPoints", "AccessPointId"),
        Vec::<String>::new(),
        "unfiltered DescribeAccessPoints in {OTHER} listed {HOME}'s access point: {:?}",
        listed.body
    );
    let by_id = other
        .send("GET", &format!("/2015-02-01/access-points?AccessPointId={access_point_id}"), None)
        .await;
    assert_not_found("DescribeAccessPoints(AccessPointId) from another Region", &by_id, "AccessPointNotFound", &not_found);
    let tagged = other
        .send(
            "POST",
            &format!("/2015-02-01/resource-tags/{access_point_id}"),
            Some(json!({ "Tags": [{ "Key": "team", "Value": "a" }] })),
        )
        .await;
    assert_not_found("TagResource of an access point from another Region", &tagged, "AccessPointNotFound", &not_found);
    let deleted = other.delete_access_point(&access_point_id).await;
    assert_not_found("DeleteAccessPoint from another Region", &deleted, "AccessPointNotFound", &not_found);
    let held = home
        .send("GET", &format!("/2015-02-01/access-points?FileSystemId={id}"), None)
        .await;
    assert_eq!(
        ids_under(&held, "AccessPoints", "AccessPointId"),
        vec![access_point_id.clone()],
        "{HOME} must still hold its access point: {:?}",
        held.body
    );
    assert_eq!(held.get("AccessPoints")[0]["LifeCycleState"], "available");

    // The ClientToken HOME used creates an access point in OTHER too, on OTHER's file system.
    let other_id = other.available_file_system("other-side").await;
    let other_access = other
        .send(
            "POST",
            "/2015-02-01/access-points",
            Some(json!({ "ClientToken": "shared-client-token", "FileSystemId": other_id })),
        )
        .await;
    assert_eq!(
        other_access.status, 200,
        "the ClientToken {HOME} used must create an access point in {OTHER}, got {} {:?}",
        other_access.status, other_access.body
    );
    assert_ne!(other_access.string("AccessPointId"), access_point_id);
}

/// A replication configuration is seen from the Region of each of its sides and from no
/// other, and its destination file system is a file system of the destination's Region.
#[tokio::test]
async fn a_replication_configuration_is_seen_from_either_side_only() {
    let home = Emulator::new();
    let other = home.in_other_region(OTHER);
    let third = home.in_other_region(THIRD);
    let source_id = home.available_file_system("replicated").await;
    let created = home
        .create_replication_configuration(&source_id, json!({ "Destinations": [{ "Region": OTHER }] }))
        .await;
    assert_eq!(created.status, 200, "CreateReplicationConfiguration: {:?}", created.body);
    let destination_id = created.get("Destinations")[0]["FileSystemId"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Each side's Region reports the configuration, by either side's id and unfiltered.
    for (region, client) in [(HOME, &home), (OTHER, &other)] {
        for selector in [String::new(), format!("FileSystemId={source_id}"), format!("FileSystemId={destination_id}")] {
            let listed = client.describe_replication_configurations(&selector).await;
            assert_eq!(
                ids_under(&listed, "Replications", "SourceFileSystemId"),
                vec![source_id.clone()],
                "DescribeReplicationConfigurations({selector:?}) in {region}: {:?}",
                listed.body
            );
        }
    }
    // A Region holding neither side does not.
    let unfiltered = third.describe_replication_configurations("").await;
    assert_eq!(
        unfiltered.get("Replications"),
        &json!([]),
        "DescribeReplicationConfigurations in {THIRD}: {:?}",
        unfiltered.body
    );
    let by_source = third
        .describe_replication_configurations(&format!("FileSystemId={source_id}"))
        .await;
    assert_eq!(by_source.status, 404, "by source id from {THIRD}: {:?}", by_source.body);
    assert_eq!(by_source.error_type.as_deref(), Some("ReplicationNotFound"));
    let removed = third.delete_replication_configuration(&source_id, "").await;
    assert_not_found(
        &format!("DeleteReplicationConfiguration from {THIRD}"),
        &removed,
        "FileSystemNotFound",
        &state::file_system_not_found_message(&source_id),
    );

    // The destination file system is OTHER's, not HOME's.
    let in_other = other.describe_file_systems(&format!("FileSystemId={destination_id}")).await;
    assert_eq!(in_other.status, 200, "{OTHER} must hold the destination: {:?}", in_other.body);
    let in_home = home.describe_file_systems(&format!("FileSystemId={destination_id}")).await;
    assert_not_found(
        &format!("DescribeFileSystems of {OTHER}'s destination from {HOME}"),
        &in_home,
        "FileSystemNotFound",
        &state::file_system_not_found_message(&destination_id),
    );
    assert_eq!(
        file_system_ids(&home.describe_file_systems("").await),
        vec![source_id.clone()],
        "{HOME} lists its source file system alone"
    );

    // The configuration is still deleted from the source's Region.
    let deleted = home.delete_replication_configuration(&source_id, "").await;
    assert_eq!(deleted.status, 204, "DeleteReplicationConfiguration from {HOME}: {:?}", deleted.body);
}

/// Percent-encode a query value (an ARN carries `:` and `/`).
fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
            other => format!("%{other:02X}"),
        })
        .collect()
}
