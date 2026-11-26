// SPDX-License-Identifier: CC0-1.0

//! A Lambda function, and an event source mapping, is a REGIONAL resource: it lives in the
//! Region it was created in and is reachable only through that Region's endpoint.
//!
//! The rules under test, each over the two Regions one engine serves:
//!
//! 1. **The same function name can be created in two Regions**, and the two are two
//!    functions: each keeps its own configuration and its own Region-qualified ARN, and
//!    deleting one leaves the other in place.
//! 2. **`ListFunctions` lists only the functions of the Region it was sent to.**
//! 3. **A function addressed by name in a Region that holds none under that name is absent**:
//!    `GetFunction` answers the modelled 404 `ResourceNotFoundException`, `Type` `User`,
//!    naming the function ARN the request resolved to in THAT Region.
//! 4. **`ListTags` on a function ARN of another Region is refused** with the modelled 404,
//!    naming the two Regions that disagree.
//! 5. **`ListEventSourceMappings` lists only the mappings of its own Region**, and a mapping of
//!    another Region is absent to `GetEventSourceMapping`.
//! 6. **`GetAccountSettings` counts only the functions of its own Region.**

use std::sync::Arc;

use base64::Engine as _;
use serde_json::{json, Value};
use service_com_amazonaws_lambda_awsgirapiservice::state::ACTIVATION_DELAY;
use service_com_amazonaws_lambda_awsgirapiservice::EmulatedService;
use smithy_server_runtime::MultiServiceRouter;

/// Where `CreateFunction` and `ListFunctions` are bound.
const FUNCTIONS_URI: &str = "/2015-03-31/functions";

/// Where the event source mapping operations are bound.
const MAPPINGS_URI: &str = "/2015-03-31/event-source-mappings";

/// Where `ListTags` is bound.
const TAGS_URI: &str = "/2017-03-31/tags";

/// Where `GetAccountSettings` is bound.
const ACCOUNT_SETTINGS_URI: &str = "/2016-08-19/account-settings";

/// One Region this suite's engine serves.
const EAST: &str = "us-east-1";

/// The other.
const WEST: &str = "us-west-2";

/// The account id every emulator ARN carries (`engine::EMULATOR_ACCOUNT_ID`).
const ACCOUNT: &str = "000000000000";

/// A well-formed execution role ARN.
const ROLE: &str = "arn:aws:iam::000000000000:role/service-role/lambda-exec";

/// What a dispatched request answered.
struct Answer {
    status: u16,
    headers: http::HeaderMap,
    body: bytes::Bytes,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    fn error_type(&self) -> Option<String> {
        self.headers
            .get("x-amzn-errortype")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.split(':').next().unwrap_or(value).to_string())
    }

    fn member(&self, name: &str) -> Option<String> {
        self.json()
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    fn message(&self) -> String {
        self.member("Message")
            .or_else(|| self.member("message"))
            .unwrap_or_default()
    }
}

/// The service mounted on its own engine, reached the way the production router reaches it.
fn router() -> MultiServiceRouter {
    let engine = Arc::new(engine::InMemoryEngine::new());
    let mut router = MultiServiceRouter::new();
    router.set_request_authentication(false);
    router.register_service(EmulatedService::new(engine));
    router
}

/// Dispatch one request to `region`'s endpoint, signed for that Region's scope (the
/// signature itself is not verified: the harness turns request authentication off).
async fn call(
    router: &MultiServiceRouter,
    region: &str,
    method: &str,
    uri: &str,
    body: &Value,
) -> Answer {
    let host = format!("lambda.{region}.amazonaws.com");
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential=emulator-test-key/20260101/{region}/lambda/aws4_request, \
         SignedHeaders=host, Signature=not-verified"
    );
    let payload = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).expect("the request body serializes")
    };
    let request = http::Request::builder()
        .method(method)
        .uri(format!("http://{host}{uri}"))
        .header("host", host)
        .header("authorization", authorization)
        .header("content-type", "application/json")
        .body(bytes::Bytes::from(payload))
        .expect("the test request must build");
    let (parts, body) = router.dispatch(request).await.into_parts();
    Answer {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body,
    }
}

/// The unqualified ARN a function of `name` carries in `region`.
fn function_arn(region: &str, name: &str) -> String {
    format!("arn:aws:lambda:{region}:{ACCOUNT}:function:{name}")
}

/// Create the function `name` in `region` with `description` and `memory`, tagged with the
/// Region it was created in, and assert the create succeeded.
async fn create_function(
    router: &MultiServiceRouter,
    region: &str,
    name: &str,
    description: &str,
    memory: i32,
) -> Answer {
    let package: Vec<u8> = (0..64u8).collect();
    let created = call(
        router,
        region,
        "POST",
        FUNCTIONS_URI,
        &json!({
            "FunctionName": name,
            "Role": ROLE,
            "Runtime": "python3.12",
            "Handler": "index.handler",
            "Description": description,
            "MemorySize": memory,
            "Tags": { "home": region },
            "Code": { "ZipFile": base64::engine::general_purpose::STANDARD.encode(&package) },
        }),
    )
    .await;
    assert_eq!(
        created.status,
        201,
        "CreateFunction {name:?} in {region} must succeed, got {} {}",
        created.status,
        created.text()
    );
    created
}

/// `GetFunction` on `reference` through `region`'s endpoint.
async fn get_function(router: &MultiServiceRouter, region: &str, reference: &str) -> Answer {
    call(
        router,
        region,
        "GET",
        &format!("{FUNCTIONS_URI}/{reference}"),
        &Value::Null,
    )
    .await
}

/// The names `ListFunctions` reports through `region`'s endpoint.
async fn listed_function_names(router: &MultiServiceRouter, region: &str) -> Vec<String> {
    let listed = call(router, region, "GET", FUNCTIONS_URI, &Value::Null).await;
    assert_eq!(listed.status, 200, "ListFunctions in {region}: {}", listed.text());
    listed.json()["Functions"]
        .as_array()
        .map(|functions| {
            functions
                .iter()
                .filter_map(|function| function["FunctionName"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Assert `answer` is the modelled 404 `ResourceNotFoundException` with `message`.
fn assert_not_found(case: &str, answer: &Answer, message: &str) {
    assert_eq!(answer.status, 404, "{case}: expected 404, got {} {}", answer.status, answer.text());
    assert_eq!(
        answer.error_type().as_deref(),
        Some("ResourceNotFoundException"),
        "{case}: x-amzn-errortype, body {}",
        answer.text()
    );
    assert_eq!(answer.member("Type").as_deref(), Some("User"), "{case}: Type, body {}", answer.text());
    assert_eq!(answer.message(), message, "{case}: message");
}

/// RULE 1: the same name in two Regions is two functions, each with its own configuration.
#[tokio::test]
async fn the_same_function_name_in_two_regions_is_two_independent_functions() {
    let router = router();
    let east = create_function(&router, EAST, "same", "the eastern one", 256).await;
    let west = create_function(&router, WEST, "same", "the western one", 512).await;
    assert_eq!(east.member("FunctionArn"), Some(function_arn(EAST, "same")));
    assert_eq!(west.member("FunctionArn"), Some(function_arn(WEST, "same")));

    // A second create of the name in a Region that already holds it is still the conflict.
    let package: Vec<u8> = (0..64u8).collect();
    let again = call(
        &router,
        WEST,
        "POST",
        FUNCTIONS_URI,
        &json!({
            "FunctionName": "same",
            "Role": ROLE,
            "Runtime": "python3.12",
            "Handler": "index.handler",
            "Code": { "ZipFile": base64::engine::general_purpose::STANDARD.encode(&package) },
        }),
    )
    .await;
    assert_eq!(again.status, 409, "a duplicate in one Region conflicts: {}", again.text());
    assert_eq!(again.message(), "Function already exist: same");

    for (region, description, memory) in [(EAST, "the eastern one", 256), (WEST, "the western one", 512)] {
        let read = get_function(&router, region, "same").await;
        assert_eq!(read.status, 200, "GetFunction in {region}: {}", read.text());
        let configuration = &read.json()["Configuration"];
        assert_eq!(configuration["FunctionArn"], json!(function_arn(region, "same")), "{region}");
        assert_eq!(configuration["Description"], json!(description), "{region}");
        assert_eq!(configuration["MemorySize"], json!(memory), "{region}");
        assert!(
            configuration.get("Environment").and_then(|environment| environment.get("Error")).is_none(),
            "{region}: no environment error is reported: {configuration}"
        );
        assert_eq!(read.json()["Tags"], json!({ "home": region }), "{region}: tags");
    }

    // An update in one Region changes only that Region's function. A function cannot be
    // modified while it is still being created, so the update waits out that window.
    tokio::time::sleep(ACTIVATION_DELAY + std::time::Duration::from_millis(100)).await;
    let updated = call(
        &router,
        EAST,
        "PUT",
        &format!("{FUNCTIONS_URI}/same/configuration"),
        &json!({ "Description": "changed in the east" }),
    )
    .await;
    assert_eq!(updated.status, 200, "UpdateFunctionConfiguration: {}", updated.text());
    let west_read = get_function(&router, WEST, "same").await;
    assert_eq!(west_read.json()["Configuration"]["Description"], json!("the western one"));

    // Deleting one leaves the other in place.
    let deleted = call(&router, WEST, "DELETE", &format!("{FUNCTIONS_URI}/same"), &Value::Null).await;
    assert_eq!(deleted.status, 204, "DeleteFunction in {WEST}: {}", deleted.text());
    assert_not_found(
        "GetFunction after the western delete",
        &get_function(&router, WEST, "same").await,
        &format!("Function not found: {}", function_arn(WEST, "same")),
    );
    let east_read = get_function(&router, EAST, "same").await;
    assert_eq!(east_read.status, 200, "the eastern function survives: {}", east_read.text());
    assert_eq!(east_read.json()["Configuration"]["Description"], json!("changed in the east"));
}

/// RULE 2: `ListFunctions` lists only its own Region's functions.
#[tokio::test]
async fn list_functions_lists_only_the_functions_of_its_region() {
    let router = router();
    create_function(&router, EAST, "east-only", "east", 128).await;
    create_function(&router, EAST, "both", "east", 128).await;
    create_function(&router, WEST, "west-only", "west", 128).await;
    create_function(&router, WEST, "both", "west", 128).await;

    assert_eq!(listed_function_names(&router, EAST).await, vec!["both", "east-only"]);
    assert_eq!(listed_function_names(&router, WEST).await, vec!["both", "west-only"]);
    assert!(listed_function_names(&router, "eu-west-1").await.is_empty());
}

/// RULE 3: a name the Region holds no function under is absent there, in every form the
/// Region-less reference can take, and for a read, a write and an invocation alike.
#[tokio::test]
async fn a_function_of_another_region_is_absent_by_name() {
    let router = router();
    create_function(&router, EAST, "probe-fn", "east", 128).await;
    let missing = format!("Function not found: {}", function_arn(WEST, "probe-fn"));

    for reference in [
        "probe-fn".to_string(),
        format!("{ACCOUNT}:function:probe-fn"),
        function_arn(WEST, "probe-fn"),
    ] {
        assert_not_found(
            &format!("GetFunction {reference:?} in {WEST}"),
            &get_function(&router, WEST, &reference).await,
            &missing,
        );
    }

    let configuration = call(
        &router,
        WEST,
        "GET",
        &format!("{FUNCTIONS_URI}/probe-fn/configuration"),
        &Value::Null,
    )
    .await;
    assert_eq!(configuration.status, 404, "GetFunctionConfiguration: {}", configuration.text());

    let invoked = call(
        &router,
        WEST,
        "POST",
        &format!("{FUNCTIONS_URI}/probe-fn/invocations"),
        &json!({}),
    )
    .await;
    assert_eq!(invoked.status, 404, "Invoke: {}", invoked.text());
    assert_eq!(invoked.error_type().as_deref(), Some("ResourceNotFoundException"));

    let deleted = call(&router, WEST, "DELETE", &format!("{FUNCTIONS_URI}/probe-fn"), &Value::Null).await;
    assert_eq!(deleted.status, 404, "DeleteFunction: {}", deleted.text());

    // The function is untouched in its own Region.
    let read = get_function(&router, EAST, "probe-fn").await;
    assert_eq!(read.status, 200, "GetFunction in {EAST}: {}", read.text());
}

/// RULE 4: `ListTags` on a function ARN of another Region names the two Regions.
#[tokio::test]
async fn list_tags_on_a_function_arn_of_another_region_is_refused() {
    let router = router();
    create_function(&router, EAST, "tagged", "east", 128).await;
    let arn = function_arn(EAST, "tagged");

    let home = call(&router, EAST, "GET", &format!("{TAGS_URI}/{arn}"), &Value::Null).await;
    assert_eq!(home.status, 200, "ListTags in {EAST}: {}", home.text());
    assert_eq!(home.json()["Tags"], json!({ "home": EAST }));

    assert_not_found(
        "ListTags of an eastern ARN in the west",
        &call(&router, WEST, "GET", &format!("{TAGS_URI}/{arn}"), &Value::Null).await,
        &format!("Functions from '{EAST}' are not reachable in this region ('{WEST}')"),
    );

    // An ARN of the endpoint's own Region naming a function only another Region holds is
    // simply absent.
    let own = function_arn(WEST, "tagged");
    let absent = call(&router, WEST, "GET", &format!("{TAGS_URI}/{own}"), &Value::Null).await;
    assert_eq!(absent.status, 404, "ListTags of a western ARN: {}", absent.text());
}

/// RULE 5: event source mappings are listed and read only in their own Region.
#[tokio::test]
async fn event_source_mappings_are_listed_only_in_their_region() {
    let router = router();
    create_function(&router, EAST, "consumer", "east", 128).await;
    create_function(&router, WEST, "consumer", "west", 128).await;

    let mut uuids = Vec::new();
    for region in [EAST, WEST] {
        let created = call(
            &router,
            region,
            "POST",
            MAPPINGS_URI,
            &json!({
                "FunctionName": "consumer",
                "EventSourceArn": format!("arn:aws:sqs:{region}:{ACCOUNT}:intake"),
                "Enabled": false,
            }),
        )
        .await;
        assert_eq!(created.status, 202, "CreateEventSourceMapping in {region}: {}", created.text());
        assert_eq!(created.member("FunctionArn"), Some(function_arn(region, "consumer")));
        uuids.push(created.member("UUID").expect("a UUID"));
    }

    for (index, region) in [EAST, WEST].into_iter().enumerate() {
        let own = &uuids[index];
        let other = &uuids[1 - index];
        let listed = call(&router, region, "GET", MAPPINGS_URI, &Value::Null).await;
        assert_eq!(listed.status, 200, "ListEventSourceMappings in {region}: {}", listed.text());
        let listed: Vec<String> = listed.json()["EventSourceMappings"]
            .as_array()
            .map(|mappings| {
                mappings
                    .iter()
                    .filter_map(|mapping| mapping["UUID"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(&listed, &vec![own.clone()], "{region} lists only its own mapping");

        let filtered = call(
            &router,
            region,
            "GET",
            &format!("{MAPPINGS_URI}?FunctionName=consumer"),
            &Value::Null,
        )
        .await;
        assert_eq!(filtered.json()["EventSourceMappings"].as_array().map(Vec::len), Some(1));

        let read_own = call(&router, region, "GET", &format!("{MAPPINGS_URI}/{own}"), &Value::Null).await;
        assert_eq!(read_own.status, 200, "GetEventSourceMapping own in {region}: {}", read_own.text());
        let read_other =
            call(&router, region, "GET", &format!("{MAPPINGS_URI}/{other}"), &Value::Null).await;
        assert_eq!(read_other.status, 404, "GetEventSourceMapping other in {region}: {}", read_other.text());
        assert_eq!(read_other.error_type().as_deref(), Some("ResourceNotFoundException"));
        let delete_other =
            call(&router, region, "DELETE", &format!("{MAPPINGS_URI}/{other}"), &Value::Null).await;
        assert_eq!(delete_other.status, 404, "DeleteEventSourceMapping other in {region}: {}", delete_other.text());
    }
}

/// RULE 6: `GetAccountSettings` reports the usage of its own Region.
#[tokio::test]
async fn account_settings_count_only_the_functions_of_their_region() {
    let router = router();
    create_function(&router, EAST, "one", "east", 128).await;
    create_function(&router, EAST, "two", "east", 128).await;
    create_function(&router, WEST, "one", "west", 128).await;

    for (region, count) in [(EAST, 2), (WEST, 1), ("eu-west-1", 0)] {
        let settings = call(&router, region, "GET", ACCOUNT_SETTINGS_URI, &Value::Null).await;
        assert_eq!(settings.status, 200, "GetAccountSettings in {region}: {}", settings.text());
        assert_eq!(
            settings.json()["AccountUsage"]["FunctionCount"],
            json!(count),
            "{region}: {}",
            settings.text()
        );
    }
}
