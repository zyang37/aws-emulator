// SPDX-License-Identifier: CC0-1.0

//! `AWS::RDS::DBInstance` as Cloud Control API resolves it: in the Amazon RDS service that OWNS
//! the DB instance, whichever API created it.
//!
//! A DB instance Amazon RDS holds is one `GetResource` and `ListResources` report — in the
//! schema's own forms, with the storage size and the port as text and the master password,
//! which is write-only, nowhere — and a DB instance created, modified or deleted through this
//! service is one Amazon RDS's own API then reports created, modified or gone.
//!
//! The suites below drive both sides the way a client does: Amazon RDS's own `awsQuery`
//! surface for the owning service, and this service's own wire for the Cloud Control calls.

use serde_json::{json, Value};

use crate::emulator::{code, descriptions, element, text, Emulator};

/// The type under test.
const TYPE_NAME: &str = "AWS::RDS::DBInstance";

/// `DescribeDBInstances` of one DB instance on Amazon RDS's own API, as `(status, envelope)`.
async fn owning_read(emulator: &Emulator, identifier: &str) -> (u16, String) {
    emulator
        .rds("DescribeDBInstances", &[("DBInstanceIdentifier", identifier)])
        .await
}

/// The tags Amazon RDS's own `ListTagsForResource` reports for the DB instance `arn` names, as
/// the `(key, value)` pairs of its envelope.
async fn owning_tags(emulator: &Emulator, arn: &str) -> Vec<(String, String)> {
    let (status, body) = emulator
        .rds("ListTagsForResource", &[("ResourceName", arn)])
        .await;
    assert_eq!(status, 200, "ListTagsForResource {arn:?}: got {status} with {body}");
    // Split on the CLOSING element: the opening one may carry attributes (that envelope writes
    // `<Tag xmlns="...">`), and each piece before a `</Tag>` holds exactly one tag's members.
    let mut pieces: Vec<&str> = body.split("</Tag>").collect();
    pieces.pop();
    pieces
        .into_iter()
        .map(|tag| (element(tag, "Key"), element(tag, "Value")))
        .collect()
}

/// The model `GetResource` reports for `identifier`.
async fn reported(emulator: &Emulator, identifier: &str) -> Value {
    emulator.properties(TYPE_NAME, identifier).await
}

/// A DB instance Amazon RDS's own API created reads back through Cloud Control API — by
/// `GetResource` and in a `ListResources` page — in the schema's own forms, and without the
/// master password the create stated.
#[tokio::test]
async fn a_db_instance_amazon_rds_holds_reads_back_through_cloud_control() {
    let emulator = Emulator::with_rds();
    let (status, body) = emulator
        .rds(
            "CreateDBInstance",
            &[
                ("DBInstanceIdentifier", "reads-back-db"),
                ("DBInstanceClass", "db.t3.micro"),
                ("Engine", "postgres"),
                ("MasterUsername", "admin1"),
                ("MasterUserPassword", "a-long-password"),
                ("AllocatedStorage", "20"),
                ("Tags.Tag.1.Key", "team"),
                ("Tags.Tag.1.Value", "a"),
            ],
        )
        .await;
    assert_eq!(status, 200, "CreateDBInstance: got {status} with {body}");

    let properties = reported(&emulator, "reads-back-db").await;
    for (property, expected) in [
        ("DBInstanceIdentifier", json!("reads-back-db")),
        ("DBInstanceClass", json!("db.t3.micro")),
        ("Engine", json!("postgres")),
        ("MasterUsername", json!("admin1")),
        ("AllocatedStorage", json!("20")),
        ("Tags", json!([{ "Key": "team", "Value": "a" }])),
    ] {
        assert_eq!(
            properties.get(property),
            Some(&expected),
            "expected the read to report {property} as {expected:?}, got {properties:?}"
        );
    }
    assert!(
        properties.get("MasterUserPassword").is_none(),
        "the master password is write-only and part of no model this service reports, got \
         {properties:?}"
    );
    assert!(
        properties["Endpoint"].get("Address").is_some() && properties.get("Port").is_some_and(Value::is_string),
        "expected the endpoint and the port (as the text the schema declares it as), got \
         {properties:?}"
    );

    let listed = emulator.list(TYPE_NAME, None, None).await;
    let identifiers: Vec<String> = descriptions(&listed)
        .iter()
        .map(|description| text(description, "Identifier"))
        .collect();
    assert_eq!(identifiers, vec!["reads-back-db".to_string()]);
}

/// A DB instance created, modified and deleted through Cloud Control API is one Amazon RDS's
/// own API reports created, modified and gone — under the lower-case identifier that service
/// stores it by, whatever case the create stated.
#[tokio::test]
async fn a_db_instance_cloud_control_manages_is_amazon_rdss_own() {
    let emulator = Emulator::with_rds();
    let accepted = emulator
        .create_ok(
            TYPE_NAME,
            &json!({
                "DBInstanceIdentifier": "Managed-DB",
                "DBInstanceClass": "db.t3.micro",
                "Engine": "postgres",
                "MasterUsername": "admin1",
                "MasterUserPassword": "a-long-password",
                "AllocatedStorage": "20",
                "Tags": [{ "Key": "team", "Value": "a" }],
            }),
            None,
        )
        .await;
    let settled = emulator.settled(&text(&accepted, "RequestToken")).await;
    let identifier = text(&settled, "Identifier");
    assert_eq!(identifier, "managed-db", "expected the identifier Amazon RDS stores");
    let (status, owned) = owning_read(&emulator, &identifier).await;
    assert_eq!(status, 200, "expected Amazon RDS to hold the DB instance, got {owned}");
    assert_eq!(element(&owned, "AllocatedStorage"), "20");
    let arn = element(&owned, "DBInstanceArn");
    assert_eq!(owning_tags(&emulator, &arn).await, vec![("team".to_string(), "a".to_string())]);

    emulator
        .update_and_settle(
            TYPE_NAME,
            &identifier,
            &json!([
                { "op": "replace", "path": "/AllocatedStorage", "value": "30" },
                { "op": "replace", "path": "/Tags", "value": [{ "Key": "team", "Value": "b" }] },
            ]),
        )
        .await;
    let (_, owned) = owning_read(&emulator, &identifier).await;
    assert_eq!(element(&owned, "AllocatedStorage"), "30", "expected the modification to reach Amazon RDS");
    assert_eq!(owning_tags(&emulator, &arn).await, vec![("team".to_string(), "b".to_string())]);
    assert_eq!(reported(&emulator, &identifier).await["AllocatedStorage"], json!("30"));

    // The engine is not something `ModifyDBInstance` changes, so a patch asking for another one
    // fails with the handler's verdict rather than being dropped.
    let (status, body) = emulator
        .update(
            TYPE_NAME,
            &identifier,
            &json!([{ "op": "replace", "path": "/Engine", "value": "mysql" }]),
            None,
        )
        .await;
    assert_eq!(status, 200, "UpdateResource: got {status} with {body:?}");
    let terminal = emulator
        .terminal(&text(&body["ProgressEvent"], "RequestToken"))
        .await;
    assert_eq!(text(&terminal, "OperationStatus"), "FAILED", "got {terminal:?}");
    assert!(
        text(&terminal, "StatusMessage").contains("Engine of a AWS::RDS::DBInstance that exists"),
        "got {terminal:?}"
    );

    emulator.delete_and_settle(TYPE_NAME, &identifier).await;
    let (status, body) = owning_read(&emulator, &identifier).await;
    assert_eq!(status, 404, "expected Amazon RDS to hold no DB instance once it is deleted, got {body}");
    // Cloud Control API's `ResourceNotFoundException` is modelled as an HTTP 400.
    let (status, body) = emulator.get(TYPE_NAME, &identifier).await;
    assert_eq!(status, 400, "expected GetResource to report the DB instance gone, got {body:?}");
    assert_eq!(code(&body), "ResourceNotFoundException");
}

/// A create this handler would not apply fails the request with the handler's verdict rather
/// than settling a DB instance Amazon RDS never made.
#[tokio::test]
async fn a_create_amazon_rds_would_not_make_fails_with_the_handlers_verdict() {
    let emulator = Emulator::with_rds();
    let base = json!({
        "DBInstanceClass": "db.t3.micro",
        "Engine": "postgres",
        "MasterUsername": "admin1",
        "MasterUserPassword": "a-long-password",
        "AllocatedStorage": "20",
    });
    let with = |property: &str, value: Value| {
        let mut model = base.clone();
        model[property] = value;
        model
    };
    let without_engine = {
        let mut model = base.clone();
        model.as_object_mut().expect("an object").remove("Engine");
        model
    };
    for (case, desired, expected) in [
        (
            "no engine",
            without_engine,
            format!("DBInstanceClass and Engine are required to create a resource of type {TYPE_NAME}"),
        ),
        (
            "an undeclared property",
            with("Nope", json!(1)),
            format!("Nope is not a property of {TYPE_NAME}"),
        ),
        (
            "a property this handler does not apply",
            with("SourceDBInstanceIdentifier", json!("another-db")),
            format!(
                "SourceDBInstanceIdentifier is a property of {TYPE_NAME} this emulator's handler \
                 does not apply"
            ),
        ),
    ] {
        let accepted = emulator.create_ok(TYPE_NAME, &desired, None).await;
        let terminal = emulator.terminal(&text(&accepted, "RequestToken")).await;
        assert_eq!(
            text(&terminal, "OperationStatus"),
            "FAILED",
            "case {case:?}: expected the create to fail, got {terminal:?}"
        );
        assert!(
            text(&terminal, "StatusMessage").contains(&expected),
            "case {case:?}: expected the verdict {expected:?}, got {terminal:?}"
        );
    }
    assert!(descriptions(&emulator.list(TYPE_NAME, None, None).await).is_empty());
}
