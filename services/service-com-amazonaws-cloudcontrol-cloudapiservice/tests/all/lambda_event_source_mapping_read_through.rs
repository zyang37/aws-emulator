// SPDX-License-Identifier: CC0-1.0

//! `AWS::Lambda::EventSourceMapping` as Cloud Control API resolves it: in the AWS Lambda
//! service that OWNS the mapping, whichever API created it.
//!
//! A mapping AWS Lambda holds is one `GetResource` and `ListResources` report, and a mapping
//! created, changed or deleted through this service is one AWS Lambda's own API then reports
//! created, changed or gone — never a record of this service's own that the owning service
//! knows nothing about.
//!
//! The suites below drive both sides the way a client does: AWS Lambda's own REST surface for
//! the owning service, and this service's own wire for the Cloud Control calls. The event
//! source is an Amazon SQS queue, provisioned through this service like any other resource.

use std::io::Write;

use serde_json::{json, Value};

use crate::emulator::{code, descriptions, text, Emulator};

/// The type under test.
const TYPE_NAME: &str = "AWS::Lambda::EventSourceMapping";

/// The type the event source is: a queue the mapping polls.
const QUEUE_TYPE: &str = "AWS::SQS::Queue";

/// The role a function created here runs as. AWS Lambda serves a create naming a role no IAM
/// record is held for, so nothing has to be seeded for these cases.
const ROLE: &str = "arn:aws:iam::000000000000:role/a-mapping-role";

/// How long a wait for AWS Lambda to report a function `Active` runs, and how often it reads.
const ACTIVE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
const ACTIVE_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

/// A deployment package holding one python handler, base64-encoded as a JSON request carries
/// a blob member.
fn package() -> String {
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    archive
        .start_file("index.py", options)
        .expect("the archive takes an entry");
    archive
        .write_all(b"def handler(event, context):\n    return {}\n")
        .expect("the entry takes the source");
    let bytes = archive.finish().expect("the archive finishes").into_inner();
    aws_smithy_types::base64::encode(&bytes)
}

/// A function AWS Lambda holds under `name`, once it reports it `Active` — and its ARN.
async fn function(emulator: &Emulator, name: &str) -> String {
    let created = emulator
        .lambda_ok(
            "POST",
            "/2015-03-31/functions",
            Some(&json!({
                "FunctionName": name,
                "Role": ROLE,
                "Runtime": "python3.12",
                "Handler": "index.handler",
                "Code": { "ZipFile": package() },
            })),
        )
        .await;
    let started = std::time::Instant::now();
    loop {
        let (status, body) = emulator
            .lambda("GET", &format!("/2015-03-31/functions/{name}"), None)
            .await;
        if status == 200 && text(&body["Configuration"], "State") == "Active" {
            break;
        }
        assert!(
            started.elapsed() < ACTIVE_BUDGET,
            "function {name:?}: expected AWS Lambda to report it Active, got {status} {body:?}"
        );
        tokio::time::sleep(ACTIVE_INTERVAL).await;
    }
    text(&created, "FunctionArn")
}

/// A queue the Amazon SQS service holds under `name`, provisioned through this service — and
/// its ARN, as that type's own read reports it.
async fn queue(emulator: &Emulator, name: &str) -> String {
    let identifier = emulator
        .provision(QUEUE_TYPE, &json!({ "QueueName": name }))
        .await;
    text(&emulator.properties(QUEUE_TYPE, &identifier).await, "Arn")
}

/// `GetEventSourceMapping` on AWS Lambda's own API, as a `(status, body)` pair.
async fn owning_read(emulator: &Emulator, uuid: &str) -> (u16, Value) {
    emulator
        .lambda("GET", &format!("/2015-03-31/event-source-mappings/{uuid}"), None)
        .await
}

/// The tags AWS Lambda's own `ListTags` reports for the mapping `arn` names.
async fn owning_tags(emulator: &Emulator, arn: &str) -> Value {
    let encoded: String = arn
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect();
    emulator
        .lambda_ok("GET", &format!("/2017-03-31/tags/{encoded}"), None)
        .await["Tags"]
        .clone()
}

/// A mapping AWS Lambda's own API created reads back through Cloud Control API — by
/// `GetResource` and in a `ListResources` page — with the function it invokes reported as that
/// function's ARN, whichever form of the name the create stated.
#[tokio::test]
async fn a_mapping_aws_lambda_holds_reads_back_through_cloud_control() {
    let emulator = Emulator::with_lambda_and_sqs();
    let function_arn = function(&emulator, "reads-back-fn").await;
    let queue_arn = queue(&emulator, "reads-back-queue").await;
    let created = emulator
        .lambda_ok(
            "POST",
            "/2015-03-31/event-source-mappings/",
            Some(&json!({
                "FunctionName": "reads-back-fn",
                "EventSourceArn": queue_arn,
                "BatchSize": 4,
            })),
        )
        .await;
    let uuid = text(&created, "UUID");

    let (status, body) = emulator.get(TYPE_NAME, &uuid).await;
    assert_eq!(status, 200, "GetResource {uuid:?}: got {status} with body {body:?}");
    let description = &body["ResourceDescription"];
    assert_eq!(text(description, "Identifier"), uuid);
    let properties: Value = serde_json::from_str(&text(description, "Properties"))
        .expect("the model is a JSON document");
    for (property, expected) in [
        ("Id", json!(uuid)),
        ("FunctionName", json!(function_arn)),
        ("EventSourceArn", json!(queue_arn)),
        ("BatchSize", json!(4)),
        ("Enabled", json!(true)),
        ("EventSourceMappingArn", created["EventSourceMappingArn"].clone()),
    ] {
        assert_eq!(
            properties.get(property),
            Some(&expected),
            "expected the read to report {property} as {expected:?}, got {properties:?}"
        );
    }

    let listed = emulator.list(TYPE_NAME, None, None).await;
    let identifiers: Vec<String> = descriptions(&listed)
        .iter()
        .map(|description| text(description, "Identifier"))
        .collect();
    assert_eq!(
        identifiers,
        vec![uuid.clone()],
        "expected ListResources to report the one mapping AWS Lambda holds"
    );
}

/// A mapping created, changed and deleted through Cloud Control API is one AWS Lambda's own
/// API reports created, changed and gone — tags included.
#[tokio::test]
async fn a_mapping_cloud_control_manages_is_aws_lambdas_own() {
    let emulator = Emulator::with_lambda_and_sqs();
    function(&emulator, "managed-fn").await;
    let queue_arn = queue(&emulator, "managed-queue").await;

    let accepted = emulator
        .create_ok(
            TYPE_NAME,
            &json!({
                "FunctionName": "managed-fn",
                "EventSourceArn": queue_arn,
                "BatchSize": 5,
                "Tags": [{ "Key": "team", "Value": "a" }],
            }),
            None,
        )
        .await;
    let settled = emulator.settled(&text(&accepted, "RequestToken")).await;
    let uuid = text(&settled, "Identifier");
    let (status, owned) = owning_read(&emulator, &uuid).await;
    assert_eq!(status, 200, "expected AWS Lambda to hold the mapping, got {status} {owned:?}");
    assert_eq!(owned["BatchSize"], json!(5));
    assert_eq!(owned["State"], json!("Enabled"));
    let arn = text(&owned, "EventSourceMappingArn");
    assert_eq!(owning_tags(&emulator, &arn).await, json!({ "team": "a" }));

    emulator
        .update_and_settle(
            TYPE_NAME,
            &uuid,
            &json!([
                { "op": "replace", "path": "/BatchSize", "value": 7 },
                { "op": "replace", "path": "/Enabled", "value": false },
                { "op": "replace", "path": "/Tags", "value": [{ "Key": "team", "Value": "b" }] },
            ]),
        )
        .await;
    let (_, owned) = owning_read(&emulator, &uuid).await;
    assert_eq!(owned["BatchSize"], json!(7), "expected the update to reach AWS Lambda");
    assert_eq!(owned["State"], json!("Disabled"), "expected polling to be paused");
    assert_eq!(owning_tags(&emulator, &arn).await, json!({ "team": "b" }));

    emulator.delete_and_settle(TYPE_NAME, &uuid).await;
    let (status, _) = owning_read(&emulator, &uuid).await;
    assert_eq!(status, 404, "expected AWS Lambda to hold no mapping once it is deleted");
    // Cloud Control API's `ResourceNotFoundException` is modelled as an HTTP 400.
    let (status, body) = emulator.get(TYPE_NAME, &uuid).await;
    assert_eq!(status, 400, "expected GetResource to report the mapping gone, got {body:?}");
    assert_eq!(code(&body), "ResourceNotFoundException");
}

/// A create this handler would not apply fails the request with the handler's verdict rather
/// than settling a mapping AWS Lambda never made: a model with no function, one naming a
/// property the type does not declare, and one naming a property this handler does not apply.
#[tokio::test]
async fn a_create_aws_lambda_would_not_make_fails_with_the_handlers_verdict() {
    let emulator = Emulator::with_lambda_and_sqs();
    function(&emulator, "refused-fn").await;
    let queue_arn = queue(&emulator, "refused-queue").await;
    for (case, desired, expected) in [
        (
            "no function",
            json!({ "EventSourceArn": queue_arn }),
            format!("FunctionName is required to create a resource of type {TYPE_NAME}"),
        ),
        (
            "an undeclared property",
            json!({ "FunctionName": "refused-fn", "EventSourceArn": queue_arn, "Nope": 1 }),
            format!("Nope is not a property of {TYPE_NAME}"),
        ),
        (
            "a property this handler does not apply",
            json!({
                "FunctionName": "refused-fn",
                "EventSourceArn": queue_arn,
                "MetricsConfig": { "Metrics": ["EventCount"] },
            }),
            format!("MetricsConfig is a property of {TYPE_NAME} this emulator's handler does not apply"),
        ),
    ] {
        let accepted = emulator.create_ok(TYPE_NAME, &desired, None).await;
        let terminal = emulator.terminal(&text(&accepted, "RequestToken")).await;
        assert_eq!(
            text(&terminal, "OperationStatus"),
            "FAILED",
            "case {case:?}: expected the create to fail, got {terminal:?}"
        );
        assert_eq!(text(&terminal, "ErrorCode"), "InvalidRequest", "case {case:?}");
        assert!(
            text(&terminal, "StatusMessage").contains(&expected),
            "case {case:?}: expected the verdict {expected:?}, got {terminal:?}"
        );
    }
    let listed = emulator.list(TYPE_NAME, None, None).await;
    assert!(
        descriptions(&listed).is_empty(),
        "expected no mapping to exist after refused creates, got {listed:?}"
    );
}
