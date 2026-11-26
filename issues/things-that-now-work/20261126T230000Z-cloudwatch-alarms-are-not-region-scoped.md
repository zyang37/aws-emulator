Issue-Source: manual-region-isolation-probe
Issue-Severity: CRITICAL
Issue-Shape-Id: com.amazonaws.cloudwatch#GraniteServiceVersion20100801
Issue-Key: cloudwatch|PutMetricAlarm|same-name-other-region-overwrites
Issue-Key: cloudwatch|DescribeAlarms|lists-every-region

# CloudWatch alarms are not Region-scoped: a write in one Region silently overwrites another Region's alarm of the same name

## Operation
PutMetricAlarm, PutCompositeAlarm, PutLogAlarm, DescribeAlarms, DescribeAlarmsForMetric, DescribeAlarmHistory, DescribeAlarmContributors, DeleteAlarms, SetAlarmState, EnableAlarmActions, DisableAlarmActions, TagResource / UntagResource / ListTagsForResource (alarm ARNs), ListAlarmMuteRules (AlarmName filter)

## Description
AWS: an alarm is a regional resource. Its ARN carries the Region (`arn:aws:cloudwatch:Region:account-id:alarm:alarm-name`, `TagResourceInput$ResourceARN`) and its name "must be unique within the Amazon Web Services account and Region" (`PutMetricAlarmInput$AlarmName`). The same alarm name written through two Regions' endpoints is two independent alarms with their own configuration, state, history and tags; a read through one Region never lists or resolves another Region's alarm.

Emulator: the CloudWatch store held metric, composite and log alarms, their history and their last-published state-change documents in maps keyed by alarm NAME only. So:
1. `PutMetricAlarm(AlarmName="same", Threshold=1)` in us-east-1 followed by `PutMetricAlarm(AlarmName="same", Threshold=2)` in us-west-2 both succeeded, and afterwards DescribeAlarms in BOTH Regions reported Threshold 2.0 (with the us-west-2 ARN): the second write silently replaced the first Region's alarm — data corruption, not just a visibility leak.
2. DescribeAlarms through any Region listed the alarms of every Region (the ARN carried the right Region, but the alarm was visible everywhere); DeleteAlarms / SetAlarmState / Enable|DisableAlarmActions / DescribeAlarmHistory in one Region reached another Region's alarm of the same name; composite-alarm rules resolved their children in whichever Region held a name; the per-Region alarm quotas counted every Region together.
The same name-only lookup was repeated by other services reaching into the CloudWatch store directly (Application Auto Scaling and EC2 Auto Scaling target-tracking alarms, Cloud Control `AWS::CloudWatch::Alarm`, CloudWatch Logs managed scheduled queries of log alarms, CodeDeploy alarm gates, ECS deployment alarms, Route 53 CloudWatch-metric health checks, EC2 Auto Scaling instance-refresh monitors, ARC practice-run alarms).

Fix: alarms and their history are keyed by `AlarmKey { region, name }` (`services/service-com-amazonaws-cloudwatch-graniteserviceversion20100801/src/state.rs`, alongside the existing `MetricStreamKey` / `AlarmMuteRuleKey` precedents). Every request-scoped operation resolves names in the Region the request was signed for (`request_region`); the evaluator, the composite-rule evaluation, notifications, history and mute-rule release derive the Region from the alarm's own key / ARN; the alarm quotas are counted per Region. Cross-service callers now pass the Region of their own resource (policy, deployment, service ARN, `AlarmIdentifier.Region`, request Region) or resolve an alarm ARN in the Region it names (`alarm_reference_key` / `referenced_alarm_state_value`).

Not changed (still account-wide in this emulator, regional in AWS): metric data (`PutMetricData` / `GetMetricStatistics` / `GetMetricData` / `ListMetrics`), anomaly detectors and Contributor Insights rules. Metric series are written directly by ~40 other services through `append_datapoints`/`MetricKey`, so scoping them needs a region carried through every publisher; alarms in any Region therefore keep evaluating the account-wide series exactly as before. Dashboards are global in AWS too ("All dashboards in your account are global, not region-specific") and stay global; metric streams and alarm mute rules were already Region-keyed.

## Steps to Reproduce
1. `PutMetricAlarm` signed for us-east-1 with `AlarmName=same`, `Namespace=Region/Scope`, `MetricName=Requests`, `Statistic=Sum`, `Period=60`, `EvaluationPeriods=1`, `Threshold=1`, `ComparisonOperator=GreaterThanThreshold`.
2. The same request signed for us-west-2 with `Threshold=2`.
3. `DescribeAlarms` signed for us-east-1: before the fix it returned one alarm with `Threshold` 2.0 and the us-west-2 ARN; after the fix it returns the us-east-1 alarm with `Threshold` 1.0.
4. `DescribeAlarms` signed for us-west-2 returns only the us-west-2 alarm (Threshold 2.0); `DeleteAlarms(["same"])` signed for us-west-2 leaves the us-east-1 alarm in place.
5. Covered by `services/service-com-amazonaws-cloudwatch-graniteserviceversion20100801/tests/all/alarm_region_scope.rs`.
