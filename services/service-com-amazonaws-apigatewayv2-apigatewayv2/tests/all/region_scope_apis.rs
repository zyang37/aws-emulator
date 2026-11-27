// SPDX-License-Identifier: CC0-1.0

//! An api is a resource of exactly ONE Region: the Region the request that created it was
//! signed for.
//!
//! API Gateway is a regional service reached through a regional endpoint, so:
//!
//! > `GetApis` in Region B does not report Region A's apis, and every operation that names
//! > an api by id — the api itself, and every child it owns (routes, integrations, stages,
//! > deployments, authorizers, models) — refuses Region A's id in Region B with the very
//! > `NotFoundException` an id no api ever carried gets ("Invalid API identifier specified
//! > {account}:{ApiId}"). A refused write changes nothing in Region A. The tags of Region A's
//! > api, and of its stages, are "Resource was not found" to a `GetTags` or `UntagResource`
//! > signed for Region B. And the 600-api quota is weighed per Region.
//!
//! The rows span what the rule generalises over: readers and writers, the api and its
//! children, both kinds of tagged resource an api carries, and the two Regions each side.

use serde_json::{json, Value};
use smithy_server_runtime::MultiServiceRouter;

use crate::api_lifecycle::{as_str, call_in_region, emulator, error_code};
use crate::path_label::addressed;
use crate::resource_tag_removal::TAGS;

/// The two Regions every case spans: an api is created in one and addressed from the other.
const HOME: &str = "us-east-1";
const OTHER: &str = "eu-north-1";

/// Create an HTTP api named `name` in `region` (with one tag), and answer its id.
async fn create_api(emulator: &MultiServiceRouter, region: &str, name: &str) -> String {
    let (status, body) = call_in_region(
        emulator,
        region,
        "POST",
        "/v2/apis",
        Some(json!({ "name": name, "protocolType": "HTTP", "tags": { "team": region } })),
    )
    .await;
    assert_eq!(status, 201, "CreateApi {name:?} in {region}: got {status} {body}");
    as_str(&body, "apiId")
}

/// The ids `GetApis` reports in `region`.
async fn listed(emulator: &MultiServiceRouter, region: &str) -> Vec<String> {
    let (status, body) = call_in_region(emulator, region, "GET", "/v2/apis", None).await;
    assert_eq!(status, 200, "GetApis in {region}: got {status} {body}");
    body["items"]
        .as_array()
        .map(|items| items.iter().map(|item| as_str(item, "apiId")).collect())
        .unwrap_or_default()
}

/// The sentence an unknown api id is refused with.
fn invalid_api(api_id: &str) -> String {
    format!(
        "Invalid API identifier specified {}:{api_id}",
        engine::emulator_account_id()
    )
}

/// Assert `(status, body)` is the `NotFoundException` an unknown api id gets.
fn assert_unknown_api(case: &str, api_id: &str, status: u16, body: &Value) {
    assert_eq!(status, 404, "case {case:?}: expected 404, got {status} {body}");
    assert_eq!(error_code(body), "NotFoundException", "case {case:?}: {body}");
    assert_eq!(
        as_str(body, "message"),
        invalid_api(api_id),
        "case {case:?}: expected the unknown-id sentence, got {body}"
    );
}

/// `GetApis` in each Region reports that Region's apis and no other's.
#[tokio::test]
async fn get_apis_reports_only_the_regions_own_apis() {
    let emulator = emulator();
    let home = create_api(&emulator, HOME, "home-api").await;
    let other = create_api(&emulator, OTHER, "other-api").await;

    assert_eq!(listed(&emulator, HOME).await, vec![home.clone()], "GetApis in {HOME}");
    assert_eq!(listed(&emulator, OTHER).await, vec![other.clone()], "GetApis in {OTHER}");
    assert!(
        listed(&emulator, "ap-southeast-2").await.is_empty(),
        "GetApis in a Region nothing was created in must report no api"
    );
}

/// Every operation that names an api by id refuses another Region's id as an unknown one,
/// and a refused write leaves the api exactly as its own Region reports it.
#[tokio::test]
async fn another_regions_api_id_is_an_unknown_one() {
    let emulator = emulator();
    let api_id = create_api(&emulator, HOME, "scoped-api").await;
    let (status, route) = call_in_region(
        &emulator,
        HOME,
        "POST",
        &format!("/v2/apis/{api_id}/routes"),
        Some(json!({ "routeKey": "GET /items" })),
    )
    .await;
    assert_eq!(status, 201, "CreateRoute in {HOME}: got {status} {route}");
    let route_id = as_str(&route, "routeId");
    let (status, before) = call_in_region(&emulator, HOME, "GET", &format!("/v2/apis/{api_id}"), None).await;
    assert_eq!(status, 200, "GetApi in {HOME}: got {status} {before}");

    let rows: Vec<(&str, &str, String, Option<Value>)> = vec![
        ("GetApi", "GET", format!("/v2/apis/{api_id}"), None),
        ("UpdateApi", "PATCH", format!("/v2/apis/{api_id}"), Some(json!({ "name": "renamed" }))),
        ("DeleteApi", "DELETE", format!("/v2/apis/{api_id}"), None),
        ("ExportApi", "GET", format!("/v2/apis/{api_id}/exports/OAS30?outputType=JSON"), None),
        ("GetRoutes", "GET", format!("/v2/apis/{api_id}/routes"), None),
        ("GetRoute", "GET", format!("/v2/apis/{api_id}/routes/{route_id}"), None),
        ("CreateRoute", "POST", format!("/v2/apis/{api_id}/routes"), Some(json!({ "routeKey": "GET /other" }))),
        ("DeleteRoute", "DELETE", format!("/v2/apis/{api_id}/routes/{route_id}"), None),
        ("GetIntegrations", "GET", format!("/v2/apis/{api_id}/integrations"), None),
        ("GetStages", "GET", format!("/v2/apis/{api_id}/stages"), None),
        ("CreateStage", "POST", format!("/v2/apis/{api_id}/stages"), Some(json!({ "stageName": "dev" }))),
        ("GetDeployments", "GET", format!("/v2/apis/{api_id}/deployments"), None),
        ("GetAuthorizers", "GET", format!("/v2/apis/{api_id}/authorizers"), None),
        ("GetModels", "GET", format!("/v2/apis/{api_id}/models"), None),
    ];
    for (case, method, uri, body) in rows {
        let (status, answer) = call_in_region(&emulator, OTHER, method, &uri, body).await;
        assert_unknown_api(&format!("{case} signed for {OTHER}"), &api_id, status, &answer);
    }

    // Nothing the refused writes named moved in the api's own Region.
    let (status, after) = call_in_region(&emulator, HOME, "GET", &format!("/v2/apis/{api_id}"), None).await;
    assert_eq!(status, 200, "GetApi in {HOME} after the refused writes: got {status} {after}");
    assert_eq!(after, before, "the refused writes must leave the api as {HOME} reports it");
    let (status, routes) =
        call_in_region(&emulator, HOME, "GET", &format!("/v2/apis/{api_id}/routes"), None).await;
    assert_eq!(status, 200, "GetRoutes in {HOME}: got {status} {routes}");
    let ids: Vec<String> = routes["items"]
        .as_array()
        .map(|items| items.iter().map(|item| as_str(item, "routeId")).collect())
        .unwrap_or_default();
    assert_eq!(ids, vec![route_id], "the refused route writes must leave the routes alone");
    let (status, stages) =
        call_in_region(&emulator, HOME, "GET", &format!("/v2/apis/{api_id}/stages"), None).await;
    assert_eq!(status, 200, "GetStages in {HOME}: got {status} {stages}");
    assert!(
        stages["items"].as_array().is_none_or(Vec::is_empty),
        "the refused CreateStage must not have created a stage: {stages}"
    );
}

/// The tags of an api, and of its stage, are reported to a request signed for the api's own
/// Region and are "Resource was not found" to one signed for another; an `UntagResource`
/// signed for another Region removes nothing.
#[tokio::test]
async fn another_regions_api_tags_are_not_found() {
    let emulator = emulator();
    let api_id = create_api(&emulator, HOME, "tagged-api").await;
    let (status, stage) = call_in_region(
        &emulator,
        HOME,
        "POST",
        &format!("/v2/apis/{api_id}/stages"),
        Some(json!({ "stageName": "prod", "tags": { "tier": "prod" } })),
    )
    .await;
    assert_eq!(status, 201, "CreateStage in {HOME}: got {status} {stage}");

    for (case, arn, expected) in [
        ("the api", format!("arn:aws:apigateway:{HOME}::/apis/{api_id}"), json!({ "team": HOME })),
        (
            "its stage",
            format!("arn:aws:apigateway:{HOME}::/apis/{api_id}/stages/prod"),
            json!({ "tier": "prod" }),
        ),
    ] {
        let uri = format!("{TAGS}/{}", addressed(&arn));
        let (status, body) = call_in_region(&emulator, HOME, "GET", &uri, None).await;
        assert_eq!(status, 200, "case {case:?}: GetTags in {HOME}: got {status} {body}");
        assert_eq!(body["tags"], expected, "case {case:?}: GetTags in {HOME}");

        let (status, body) = call_in_region(&emulator, OTHER, "GET", &uri, None).await;
        assert_eq!(status, 404, "case {case:?}: GetTags in {OTHER}: got {status} {body}");
        assert_eq!(error_code(&body), "NotFoundException", "case {case:?}: {body}");

        let key = expected.as_object().and_then(|tags| tags.keys().next().cloned()).unwrap_or_default();
        let (status, body) =
            call_in_region(&emulator, OTHER, "DELETE", &format!("{uri}?tagKeys={key}"), None).await;
        assert_eq!(status, 404, "case {case:?}: UntagResource in {OTHER}: got {status} {body}");
        let (status, body) = call_in_region(&emulator, HOME, "GET", &uri, None).await;
        assert_eq!(status, 200, "case {case:?}: GetTags in {HOME} after: got {status} {body}");
        assert_eq!(body["tags"], expected, "case {case:?}: the refused untag must remove nothing");
    }
}
