Issue-Severity: HIGH
Issue-Corpus: manual
Issue-Corpus-Kind: behavioral
Issue-Commit: 92ab2a453e504dbe3d76381ebf2c40ca0a44327e

# CloudWatch Logs log groups are not region-partitioned: the same name cannot be created in two Regions, and every Region lists every Region's groups

## Operation
CreateLogGroup, DescribeLogGroups (and every operation that resolves a log group by name or ARN)

## Description
One root cause.

AWS: a CloudWatch Logs log group is a regional resource. `CreateLogGroup` documents that "Log group names must be unique within a Region for an Amazon Web Services account", its ARN (`arn:aws:logs:<region>:<account>:log-group:<name>`) carries the Region of the endpoint that created it, and each Region's endpoint resolves, enumerates and mutates only its own groups. The same name created in us-east-1 and in us-west-2 is two independent log groups with their own retention, tags, streams, events and filters; `DescribeLogGroups` through us-west-2 does not report a group created in us-east-1; and any operation addressed to us-west-2 that names a group only us-east-1 holds is refused with `ResourceNotFoundException` ("The specified log group does not exist.").

Emulator: the log store kept every log group in one map keyed by `logGroupName` alone (`log_groups: BTreeMap<String, LogGroupRecord>` in `services/service-com-amazonaws-cloudwatchlogs-logs-20140328/src/state.rs`). So:
1. `CreateLogGroup(logGroupName="same")` signed for us-east-1 succeeded, and the same create signed for us-west-2 was refused with `ResourceAlreadyExistsException`.
2. `DescribeLogGroups` signed for us-west-2 listed the groups created in us-east-1 (their ARNs correctly named us-east-1, but they were visible from every Region).
3. Everything nested under a group followed the unscoped key: `PutLogEvents` / `GetLogEvents` / `FilterLogEvents`, retention, tags, metric and subscription filters, data protection, KMS association, transformers, index policies, syslog configurations, resource-scoped policies, Live Tail, Insights queries, export tasks and the cross-service writers (Firehose, X-Ray, MWAA, ElastiCache, Directory Service, OpenSearch, Route 53 Resolver, CloudControl, ...) all read and wrote the one global group of that name, whichever Region the request named.

Fix: the store key is now `RegionalKey { region, name }` (the key the delivery resources already use), `LogGroupRecord` carries its `region`, and the state exposes `log_group`, `log_group_mut`, `has_log_group`, `log_group_by_arn`, `insert_log_group`, `remove_log_group`, `log_groups_in` and `log_groups_in_mut`, every one of which takes the Region. Each handler resolves the Region from the request's SigV4 credential scope (`state::request_region`); work that outlives the request carries the Region it was started in (`QueryRecord::region`, `ExportTaskRecord::region`, Live Tail sessions, scheduled queries through their ARN). Cross-service callers resolve a group in the Region they deliver for, or in the Region a log-group ARN names.

## Steps to Reproduce
1. logs(us-east-1).CreateLogGroup(logGroupName="same") -> 200.
2. logs(us-west-2).CreateLogGroup(logGroupName="same") -> EXPECTED 200 (a second, independent group); OBSERVED 400 ResourceAlreadyExistsException.
3. logs(us-east-1).CreateLogGroup(logGroupName="east-only") -> 200.
4. logs(us-west-2).DescribeLogGroups() -> EXPECTED only us-west-2's groups; OBSERVED "east-only" (ARN `arn:aws:logs:us-east-1:...`) among them.
5. logs(us-west-2).PutRetentionPolicy(logGroupName="east-only", retentionInDays=1) -> EXPECTED 400 ResourceNotFoundException; OBSERVED 200, changing the us-east-1 group's retention.
