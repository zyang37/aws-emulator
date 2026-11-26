// SPDX-License-Identifier: CC0-1.0

//! An alarm is a resource of ONE Region: its ARN carries the Region and its name "must be
//! unique within the Amazon Web Services account and Region" (`PutMetricAlarmInput$AlarmName`).
//! So one name written through two Regions' endpoints is two independent alarms, each with its
//! own configuration, state, history and tags, and every request-scoped operation resolves an
//! alarm name inside the Region the request was signed for.
//!
//! The rows span the operations that name an alarm — the three writers, the reads, the state
//! and action switches, the history and the delete — across several Regions, rather than
//! repeating the one recorded pair.

use serde_json::{json, Value};
use smithy_server_runtime::MultiServiceRouter;

use crate::harness::{build_router, call_in_region};

/// The Regions the same alarm name is written through.
const REGIONS: [&str; 3] = ["us-east-1", "us-west-2", "eu-central-1"];

/// A `PutMetricAlarm` request for `name` whose `Threshold` is `threshold`.
fn metric_alarm(name: &str, threshold: f64) -> Value {
    json!({
        "AlarmName": name,
        "Namespace": "Region/Scope",
        "MetricName": "Requests",
        "Statistic": "Sum",
        "Period": 60,
        "EvaluationPeriods": 1,
        "Threshold": threshold,
        "ComparisonOperator": "GreaterThanThreshold",
    })
}

/// Call `operation` in `region` and insist it succeeded, returning the body.
async fn ok_in(router: &MultiServiceRouter, region: &str, operation: &str, body: &Value) -> Value {
    let (status, answer) = call_in_region(router, region, operation, body).await;
    assert_eq!(status, 200, "{operation} in {region}: {answer}");
    answer
}

/// The metric alarms `DescribeAlarms` lists through `region`, as (name, threshold, ARN).
async fn listed_metric_alarms(router: &MultiServiceRouter, region: &str) -> Vec<(String, f64, String)> {
    let answer = ok_in(router, region, "DescribeAlarms", &json!({})).await;
    answer["MetricAlarms"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|alarm| {
            (
                alarm["AlarmName"].as_str().unwrap_or_default().to_string(),
                alarm["Threshold"].as_f64().unwrap_or(f64::NAN),
                alarm["AlarmArn"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// The `alarm:<name>` ARN suffix and the Region segment an ARN of `region` carries.
fn names_region(arn: &str, region: &str) -> bool {
    arn.starts_with(&format!("arn:aws:cloudwatch:{region}:"))
}

#[tokio::test]
async fn the_same_name_in_several_regions_is_several_independent_alarms() {
    let router = build_router();
    for (index, region) in REGIONS.iter().enumerate() {
        ok_in(&router, region, "PutMetricAlarm", &metric_alarm("same", index as f64 + 1.0)).await;
    }
    for (index, region) in REGIONS.iter().enumerate() {
        let listed = listed_metric_alarms(&router, region).await;
        assert_eq!(listed.len(), 1, "{region} lists only its own alarm: {listed:?}");
        let (name, threshold, arn) = &listed[0];
        assert_eq!(name, "same");
        assert_eq!(
            *threshold,
            index as f64 + 1.0,
            "a write in another Region must not overwrite the alarm of {region}"
        );
        assert!(names_region(arn, region), "{arn} names {region}");
    }
}

#[tokio::test]
async fn describe_alarms_lists_only_the_alarms_of_the_request_region() {
    let router = build_router();
    ok_in(&router, "us-east-1", "PutMetricAlarm", &metric_alarm("east-only", 1.0)).await;
    ok_in(&router, "us-west-2", "PutMetricAlarm", &metric_alarm("west-only", 2.0)).await;

    for (region, own, foreign) in [
        ("us-east-1", "east-only", "west-only"),
        ("us-west-2", "west-only", "east-only"),
    ] {
        let names: Vec<String> = listed_metric_alarms(&router, region)
            .await
            .into_iter()
            .map(|(name, _, _)| name)
            .collect();
        assert_eq!(names, vec![own.to_string()], "{region}");
        // Naming the other Region's alarm explicitly finds nothing either.
        let named = ok_in(&router, region, "DescribeAlarms", &json!({ "AlarmNames": [foreign] })).await;
        assert_eq!(named["MetricAlarms"], json!([]), "{region} names {foreign}");
    }
    // A Region nothing was written in lists nothing.
    assert!(listed_metric_alarms(&router, "eu-central-1").await.is_empty());
}

#[tokio::test]
async fn deleting_an_alarm_in_one_region_leaves_the_other_regions_alarm() {
    let router = build_router();
    for region in REGIONS {
        ok_in(&router, region, "PutMetricAlarm", &metric_alarm("doomed", 5.0)).await;
    }
    ok_in(&router, "us-west-2", "DeleteAlarms", &json!({ "AlarmNames": ["doomed"] })).await;

    assert!(listed_metric_alarms(&router, "us-west-2").await.is_empty());
    for region in ["us-east-1", "eu-central-1"] {
        let listed = listed_metric_alarms(&router, region).await;
        assert_eq!(listed.len(), 1, "{region} keeps its alarm: {listed:?}");
        assert!(names_region(&listed[0].2, region));
    }
}

#[tokio::test]
async fn set_alarm_state_and_action_switches_reach_only_the_request_regions_alarm() {
    let router = build_router();
    ok_in(&router, "us-east-1", "PutMetricAlarm", &metric_alarm("switched", 1.0)).await;
    ok_in(&router, "us-west-2", "PutMetricAlarm", &metric_alarm("switched", 1.0)).await;

    ok_in(
        &router,
        "us-west-2",
        "SetAlarmState",
        &json!({ "AlarmName": "switched", "StateValue": "ALARM", "StateReason": "west only" }),
    )
    .await;
    ok_in(&router, "us-west-2", "DisableAlarmActions", &json!({ "AlarmNames": ["switched"] })).await;

    let read = |region: &'static str| {
        let router = &router;
        async move {
            let answer = ok_in(router, region, "DescribeAlarms", &json!({ "AlarmNames": ["switched"] })).await;
            answer["MetricAlarms"][0].clone()
        }
    };
    let west = read("us-west-2").await;
    assert_eq!(west["StateValue"], "ALARM");
    assert_eq!(west["ActionsEnabled"], false);
    let east = read("us-east-1").await;
    assert_ne!(east["StateValue"], "ALARM", "the east alarm was not forced: {east}");
    assert_eq!(east["ActionsEnabled"], true, "the east alarm keeps its actions: {east}");

    // A name no alarm of the request's Region carries is not found, whatever another Region
    // holds under it.
    let (status, _) = call_in_region(
        &router,
        "eu-central-1",
        "SetAlarmState",
        &json!({ "AlarmName": "switched", "StateValue": "OK", "StateReason": "nowhere" }),
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn alarm_history_is_kept_per_region() {
    let router = build_router();
    ok_in(&router, "us-east-1", "PutMetricAlarm", &metric_alarm("chronicled", 1.0)).await;
    ok_in(&router, "us-west-2", "PutMetricAlarm", &metric_alarm("chronicled", 2.0)).await;
    ok_in(&router, "us-west-2", "PutMetricAlarm", &metric_alarm("chronicled", 3.0)).await;

    for (region, expected) in [("us-east-1", 1), ("us-west-2", 2), ("eu-central-1", 0)] {
        for body in [json!({ "AlarmName": "chronicled" }), json!({})] {
            let answer = ok_in(&router, region, "DescribeAlarmHistory", &body).await;
            let items = answer["AlarmHistoryItems"].as_array().cloned().unwrap_or_default();
            assert_eq!(items.len(), expected, "{region} {body}: {items:?}");
        }
    }
}

#[tokio::test]
async fn composite_alarm_references_resolve_in_the_request_region() {
    let router = build_router();
    // The child exists only in us-east-1, so a composite alarm over it is accepted there and
    // refused in us-west-2, where no alarm of that name exists.
    ok_in(&router, "us-east-1", "PutMetricAlarm", &metric_alarm("child", 1.0)).await;
    let composite = json!({ "AlarmName": "parent", "AlarmRule": "ALARM(\"child\")" });
    ok_in(&router, "us-east-1", "PutCompositeAlarm", &composite).await;
    let (status, _) = call_in_region(&router, "us-west-2", "PutCompositeAlarm", &composite).await;
    assert_eq!(status, 400, "us-west-2 holds no alarm named child");

    // A metric alarm of the composite alarm's name in ANOTHER Region is no conflict of kinds.
    ok_in(&router, "us-west-2", "PutMetricAlarm", &metric_alarm("parent", 9.0)).await;

    let composites = |region: &'static str| {
        let router = &router;
        async move {
            let answer = ok_in(
                router,
                region,
                "DescribeAlarms",
                &json!({ "AlarmTypes": ["CompositeAlarm", "MetricAlarm"] }),
            )
            .await;
            (answer["CompositeAlarms"].clone(), answer["MetricAlarms"].clone())
        }
    };
    let (east_composites, east_metrics) = composites("us-east-1").await;
    assert_eq!(east_composites.as_array().map(Vec::len), Some(1));
    assert_eq!(east_metrics[0]["AlarmName"], "child");
    let (west_composites, west_metrics) = composites("us-west-2").await;
    assert_eq!(west_composites, json!([]));
    assert_eq!(west_metrics[0]["AlarmName"], "parent");

    // The child cannot be deleted in its own Region while the parent references it, but
    // deleting the unrelated alarm of the parent's name in another Region is unaffected.
    let (status, _) =
        call_in_region(&router, "us-east-1", "DeleteAlarms", &json!({ "AlarmNames": ["child"] })).await;
    assert_eq!(status, 400);
    ok_in(&router, "us-west-2", "DeleteAlarms", &json!({ "AlarmNames": ["parent"] })).await;
    let (east_composites, _) = composites("us-east-1").await;
    assert_eq!(east_composites.as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn tags_reach_only_the_alarm_of_the_region_the_arn_names() {
    let router = build_router();
    let mut arns = Vec::new();
    for region in ["us-east-1", "us-west-2"] {
        ok_in(&router, region, "PutMetricAlarm", &metric_alarm("tagged", 1.0)).await;
        arns.push(listed_metric_alarms(&router, region).await[0].2.clone());
    }
    ok_in(
        &router,
        "us-west-2",
        "TagResource",
        &json!({ "ResourceARN": arns[1], "Tags": [{ "Key": "team", "Value": "west" }] }),
    )
    .await;
    let west = ok_in(&router, "us-west-2", "ListTagsForResource", &json!({ "ResourceARN": arns[1] })).await;
    assert_eq!(west["Tags"], json!([{ "Key": "team", "Value": "west" }]));
    let east = ok_in(&router, "us-east-1", "ListTagsForResource", &json!({ "ResourceARN": arns[0] })).await;
    assert_eq!(east["Tags"], json!([]), "the east alarm carries no tag: {east}");
}
