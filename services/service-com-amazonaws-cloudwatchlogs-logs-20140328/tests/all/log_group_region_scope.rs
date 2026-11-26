// SPDX-License-Identifier: CC0-1.0

//! End-to-end tests for the REGION a log group belongs to.
//!
//! The rule under test: a log group belongs to the Region the request that created it was
//! signed for. Its name is unique only within that Region, so the same name created through a
//! second Region's endpoint is a SECOND, independent log group whose ARN carries that Region;
//! every other Region's endpoint holds none of it — a read, a write or a delete addressed there
//! is refused with the operation's modelled `ResourceNotFoundException`, an enumeration there
//! does not report it — and everything stored under a log group (its retention, its tags, its
//! streams and their events, its filters) follows the group. Nothing a refused call touched
//! changes what the creating Region's endpoint reports.
//!
//! Every case drives the service the way a client does — `POST /` with
//! `X-Amz-Target: Logs_20140328.<Operation>` through the router that mounts it — with the SigV4
//! credential scope naming the Region, so a response a handler does not compute from the
//! shared store cannot pass. The cases run over several Region pairs, in both directions.

use serde_json::{json, Value};

use crate::harness::{base_ms, batch, messages, Logs};

/// The modelled error code each refusal of an unheld log group carries.
const NOT_FOUND: &str = "ResourceNotFoundException";

/// The modelled error code a create of a name its own Region already holds carries.
const ALREADY_EXISTS: &str = "ResourceAlreadyExistsException";

/// The Region pairs every case runs over. Each is used in BOTH directions: a group created
/// through one endpoint must be absent from the other's, whichever one created it.
const PAIRS: [(&str, &str); 3] = [
    ("us-east-1", "us-west-2"),
    ("eu-west-2", "ap-southeast-2"),
    ("ap-northeast-1", "eu-central-1"),
];

/// Every pair, in both directions: `(home, away)`.
fn directions() -> Vec<(&'static str, &'static str)> {
    PAIRS
        .iter()
        .flat_map(|&(one, two)| [(one, two), (two, one)])
        .collect()
}

/// The log groups `region`'s endpoint reports for one `DescribeLogGroups` request, walked to
/// the end through every `nextToken` it hands back.
async fn describe_all(logs: &Logs, region: &str, request: &Value) -> Vec<Value> {
    let mut groups = Vec::new();
    let mut request = request.clone();
    loop {
        let page = logs.ok_in_region(region, "DescribeLogGroups", &request).await;
        groups.extend(
            page.get("logGroups")
                .and_then(Value::as_array)
                .unwrap_or_else(|| panic!("DescribeLogGroups must return logGroups, got {page}"))
                .iter()
                .cloned(),
        );
        match page.get("nextToken").and_then(Value::as_str) {
            Some(token) => request["nextToken"] = json!(token),
            None => return groups,
        }
    }
}

/// The names of `groups`, in the order reported.
fn names(groups: &[Value]) -> Vec<String> {
    groups
        .iter()
        .map(|group| {
            group
                .get("logGroupName")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("a log group carries logGroupName, got {group}"))
                .to_string()
        })
        .collect()
}

/// The one log group `region`'s endpoint reports under `name`, if any.
async fn group_in(logs: &Logs, region: &str, name: &str) -> Option<Value> {
    let groups = describe_all(logs, region, &json!({"logGroupIdentifiers": [name]})).await;
    assert!(
        groups.len() <= 1,
        "case {region}/{name}: at most one log group is reported under one name, got {groups:?}"
    );
    groups.into_iter().next()
}

/// The same name in two Regions is two log groups: both creates succeed, each group carries
/// its own Region's ARN, and the retention and tags written through one endpoint are that
/// endpoint's group's alone. A second create in the SAME Region is still a conflict.
#[tokio::test]
async fn the_same_name_in_two_regions_is_two_independent_log_groups() {
    for (home, away) in directions() {
        let logs = Logs::new();
        let name = "/region-scope/shared-name";
        let create = json!({"logGroupName": name, "tags": {"origin": "create"}});
        logs.ok_in_region(home, "CreateLogGroup", &create).await;
        logs.ok_in_region(away, "CreateLogGroup", &create).await;

        let again = logs.err_in_region(home, "CreateLogGroup", &create).await;
        assert_eq!(
            again, ALREADY_EXISTS,
            "case {home}: a second create of a name its own Region holds is a conflict"
        );

        for (region, days, tag) in [(home, 7, "home"), (away, 30, "away")] {
            logs.ok_in_region(
                region,
                "PutRetentionPolicy",
                &json!({"logGroupName": name, "retentionInDays": days}),
            )
            .await;
            logs.ok_in_region(
                region,
                "TagLogGroup",
                &json!({"logGroupName": name, "tags": {"side": tag}}),
            )
            .await;
        }

        for (region, days, tag) in [(home, 7, "home"), (away, 30, "away")] {
            let group = group_in(&logs, region, name)
                .await
                .unwrap_or_else(|| panic!("case {region}: the group created there is reported"));
            let arn = group["logGroupArn"].as_str().unwrap_or_default().to_string();
            assert!(
                arn.starts_with(&format!("arn:aws:logs:{region}:")),
                "case {region}: the group's ARN carries the Region it was created in, got {arn}"
            );
            assert_eq!(
                group["retentionInDays"],
                json!(days),
                "case {region}: the retention is the one written through this Region, got {group}"
            );

            let expected_tags = json!({"origin": "create", "side": tag});
            let by_name = logs
                .ok_in_region(region, "ListTagsLogGroup", &json!({"logGroupName": name}))
                .await;
            assert_eq!(
                by_name["tags"], expected_tags,
                "case {region}: ListTagsLogGroup reports this Region's group's own tags"
            );
            let by_arn = logs
                .ok_in_region(region, "ListTagsForResource", &json!({"resourceArn": arn}))
                .await;
            assert_eq!(
                by_arn["tags"], expected_tags,
                "case {region}: ListTagsForResource reports this Region's group's own tags"
            );
        }

        // Deleting one Region's group leaves the other's standing.
        logs.ok_in_region(home, "DeleteLogGroup", &json!({"logGroupName": name}))
            .await;
        assert!(
            group_in(&logs, home, name).await.is_none(),
            "case {home}: the deleted group is gone from its own Region"
        );
        let survivor = group_in(&logs, away, name).await.unwrap_or_else(|| {
            panic!("case {home}->{away}: deleting {home}'s group leaves {away}'s standing")
        });
        assert_eq!(
            survivor["retentionInDays"],
            json!(30),
            "case {away}: the surviving group keeps its own retention, got {survivor}"
        );
    }
}

/// `DescribeLogGroups` (and `ListLogGroups`) enumerate only the Region the request is
/// addressed to — with no filter, with a name prefix, with a name pattern, by identifier and
/// across pages — however many groups another Region holds under the same names.
#[tokio::test]
async fn describe_log_groups_lists_only_the_requesting_regions_groups() {
    for (home, away) in directions() {
        let logs = Logs::new();
        let home_names = ["/scope/alpha", "/scope/beta", "/scope/shared"];
        let away_names = ["/scope/gamma", "/scope/shared", "/other/delta"];
        for name in home_names {
            logs.ok_in_region(home, "CreateLogGroup", &json!({"logGroupName": name}))
                .await;
        }
        for name in away_names {
            logs.ok_in_region(away, "CreateLogGroup", &json!({"logGroupName": name}))
                .await;
        }

        // Rows: the request, and what each Region reports for it, in name order.
        let rows: [(&str, Value, Vec<&str>, Vec<&str>); 6] = [
            (
                "no filter",
                json!({}),
                vec!["/scope/alpha", "/scope/beta", "/scope/shared"],
                vec!["/other/delta", "/scope/gamma", "/scope/shared"],
            ),
            (
                "one group per page",
                json!({"limit": 1}),
                vec!["/scope/alpha", "/scope/beta", "/scope/shared"],
                vec!["/other/delta", "/scope/gamma", "/scope/shared"],
            ),
            (
                "a name prefix",
                json!({"logGroupNamePrefix": "/scope/"}),
                vec!["/scope/alpha", "/scope/beta", "/scope/shared"],
                vec!["/scope/gamma", "/scope/shared"],
            ),
            (
                "a name pattern",
                json!({"logGroupNamePattern": "a"}),
                vec!["/scope/alpha", "/scope/beta", "/scope/shared"],
                vec!["/other/delta", "/scope/gamma", "/scope/shared"],
            ),
            (
                "a name pattern only the other Region's group matches",
                json!({"logGroupNamePattern": "gamma"}),
                vec![],
                vec!["/scope/gamma"],
            ),
            (
                "identifiers naming groups of both Regions",
                json!({"logGroupIdentifiers": ["/scope/alpha", "/scope/gamma", "/scope/shared"]}),
                vec!["/scope/alpha", "/scope/shared"],
                vec!["/scope/gamma", "/scope/shared"],
            ),
        ];
        for (label, request, at_home, at_away) in rows {
            for (region, expected) in [(home, at_home), (away, at_away)] {
                let reported = names(&describe_all(&logs, region, &request).await);
                assert_eq!(
                    reported, expected,
                    "case {label} in {region} (pair {home}/{away}): DescribeLogGroups reports \
                     only this Region's groups"
                );
            }
        }

        // Every reported group's ARN carries the Region it was reported by.
        for region in [home, away] {
            for group in describe_all(&logs, region, &json!({})).await {
                let arn = group["arn"].as_str().unwrap_or_default();
                assert!(
                    arn.starts_with(&format!("arn:aws:logs:{region}:")),
                    "case {region}: a reported group's ARN carries this Region, got {arn}"
                );
            }
        }

        // ListLogGroups is the same enumeration.
        for (region, expected) in [(home, home_names.len()), (away, away_names.len())] {
            let listed = logs.ok_in_region(region, "ListLogGroups", &json!({})).await;
            let count = listed["logGroups"].as_array().map_or(0, Vec::len);
            assert_eq!(
                count, expected,
                "case {region}: ListLogGroups lists only this Region's groups, got {listed}"
            );
        }
    }
}

/// The streams and events of a log group are that group's: a `PutLogEvents` into one Region's
/// group is never read back through another Region's group of the same name.
#[tokio::test]
async fn log_events_do_not_cross_regions_between_groups_of_the_same_name() {
    for (home, away) in directions() {
        let logs = Logs::new();
        let (group, stream) = ("/region-scope/events", "app");
        for region in [home, away] {
            logs.ok_in_region(region, "CreateLogGroup", &json!({"logGroupName": group}))
                .await;
            logs.ok_in_region(
                region,
                "CreateLogStream",
                &json!({"logGroupName": group, "logStreamName": stream}),
            )
            .await;
        }
        let at = base_ms();
        for (offset, region) in [(0, home), (1, away)] {
            let mut body = json!({"logGroupName": group, "logStreamName": stream});
            let message = format!("written in {region}");
            body["logEvents"] = batch(&[(at + offset, message.as_str())]);
            logs.ok_in_region(region, "PutLogEvents", &body).await;
        }

        for region in [home, away] {
            let expected = vec![format!("written in {region}")];
            let page = logs
                .ok_in_region(
                    region,
                    "GetLogEvents",
                    &json!({"logGroupName": group, "logStreamName": stream, "startFromHead": true}),
                )
                .await;
            assert_eq!(
                messages(&page),
                expected,
                "case {region} (pair {home}/{away}): GetLogEvents reads only this Region's group"
            );
            let filtered = logs
                .ok_in_region(region, "FilterLogEvents", &json!({"logGroupName": group}))
                .await;
            assert_eq!(
                messages(&filtered),
                expected,
                "case {region} (pair {home}/{away}): FilterLogEvents reads only this Region's group"
            );
        }
    }
}

/// A log group that only another Region holds is a log group this endpoint does not hold:
/// every operation that addresses it is refused as not found, and none of those refusals
/// changes what the creating Region reports.
#[tokio::test]
async fn operations_on_a_group_from_another_region_are_not_found() {
    let group = "/region-scope/home-only";
    let stream = "app";
    // Rows: the operation, and its body naming the home Region's group.
    let rows: Vec<(&str, Value)> = vec![
        ("CreateLogStream", json!({"logGroupName": group, "logStreamName": "new"})),
        ("DescribeLogStreams", json!({"logGroupName": group})),
        ("DeleteLogStream", json!({"logGroupName": group, "logStreamName": stream})),
        (
            "PutLogEvents",
            json!({
                "logGroupName": group,
                "logStreamName": stream,
                "logEvents": [{"timestamp": base_ms(), "message": "stray"}],
            }),
        ),
        ("GetLogEvents", json!({"logGroupName": group, "logStreamName": stream})),
        ("FilterLogEvents", json!({"logGroupName": group})),
        ("PutRetentionPolicy", json!({"logGroupName": group, "retentionInDays": 1})),
        ("DeleteRetentionPolicy", json!({"logGroupName": group})),
        (
            "PutMetricFilter",
            json!({
                "logGroupName": group,
                "filterName": "errors",
                "filterPattern": "ERROR",
                "metricTransformations": [
                    {"metricName": "Errors", "metricNamespace": "App", "metricValue": "1"}
                ],
            }),
        ),
        ("DeleteMetricFilter", json!({"logGroupName": group, "filterName": "kept"})),
        ("DescribeSubscriptionFilters", json!({"logGroupName": group})),
        ("TagLogGroup", json!({"logGroupName": group, "tags": {"stray": "tag"}})),
        ("ListTagsLogGroup", json!({"logGroupName": group})),
        ("DeleteLogGroup", json!({"logGroupName": group})),
    ];

    for (home, away) in directions() {
        let logs = Logs::new();
        logs.ok_in_region(home, "CreateLogGroup", &json!({"logGroupName": group}))
            .await;
        logs.ok_in_region(
            home,
            "CreateLogStream",
            &json!({"logGroupName": group, "logStreamName": stream}),
        )
        .await;
        logs.ok_in_region(
            home,
            "PutRetentionPolicy",
            &json!({"logGroupName": group, "retentionInDays": 14}),
        )
        .await;
        logs.ok_in_region(
            home,
            "PutMetricFilter",
            &json!({
                "logGroupName": group,
                "filterName": "kept",
                "filterPattern": "WARN",
                "metricTransformations": [
                    {"metricName": "Warnings", "metricNamespace": "App", "metricValue": "1"}
                ],
            }),
        )
        .await;
        let mut write = json!({"logGroupName": group, "logStreamName": stream});
        write["logEvents"] = batch(&[(base_ms(), "kept event")]);
        logs.ok_in_region(home, "PutLogEvents", &write).await;
        let found = group_in(&logs, home, group)
            .await
            .unwrap_or_else(|| panic!("case {home}: the home group exists"));
        let arn = found["logGroupArn"].as_str().unwrap_or_default().to_string();

        for (operation, body) in &rows {
            let code = logs.err_in_region(away, operation, body).await;
            assert_eq!(
                code, NOT_FOUND,
                "case {operation} in {away} (group held by {home}): a group only another Region \
                 holds is not found"
            );
        }
        // Addressed by the home group's own ARN, the tagging operations of the away endpoint
        // hold no such group either.
        for (operation, body) in [
            ("ListTagsForResource", json!({"resourceArn": arn})),
            (
                "TagResource",
                json!({"resourceArn": arn, "tags": {"stray": "tag"}}),
            ),
        ] {
            let code = logs.err_in_region(away, operation, &body).await;
            assert_eq!(
                code, NOT_FOUND,
                "case {operation} in {away} by {home}'s ARN: the away endpoint holds no such group"
            );
        }
        assert!(
            group_in(&logs, away, group).await.is_none(),
            "case {away}: the away endpoint reports no group of that name"
        );

        // The home Region's group is untouched by every refusal above.
        let kept = group_in(&logs, home, group)
            .await
            .unwrap_or_else(|| panic!("case {home}: no refusal in {away} deleted the home group"));
        assert_eq!(
            (kept["retentionInDays"].clone(), kept["metricFilterCount"].clone()),
            (json!(14), json!(1)),
            "case {home}: the home group keeps its retention and its one metric filter, got {kept}"
        );
        let tags = logs
            .ok_in_region(home, "ListTagsLogGroup", &json!({"logGroupName": group}))
            .await;
        assert_eq!(
            tags["tags"],
            json!({}),
            "case {home}: no tag written in {away} reached the home group, got {tags}"
        );
        let events = logs
            .ok_in_region(
                home,
                "GetLogEvents",
                &json!({"logGroupName": group, "logStreamName": stream, "startFromHead": true}),
            )
            .await;
        assert_eq!(
            messages(&events),
            vec!["kept event".to_string()],
            "case {home}: the home stream holds only its own event"
        );
    }
}
