// SPDX-License-Identifier: CC0-1.0

//! The error channel a destination's `CloudWatchLoggingOptions` opens: what a delivery that
//! the destination did not take reports, and where.
//!
//! A delivery happens with no client call at all ([`super`]), so a producer learns nothing
//! about one that failed from the API it put its records through — "The Amazon CloudWatch
//! logging options for your Firehose stream" (`CloudWatchLoggingOptions`) is the one channel
//! the service gives an operator for it. A destination whose options are `Enabled` has each
//! failed delivery written as ONE log event into the `LogGroupName` / `LogStreamName` they
//! name, so a misconfigured stream and a healthy one can be told apart by reading that
//! stream; a destination that enables none, and a healthy delivery, write nothing at all.
//!
//! The event is the document Firehose publishes for a failed delivery: the stream it belongs
//! to, the destination it was going to, the stream's version, the condition's own
//! `errorCode` and the message that code states ([`DestinationError`]).
//!
//! The same channel carries what went wrong BEFORE a delivery as well: a stream fed by a
//! configured source whose source read failed publishes its own `errorCode` here
//! ([`source_error_event`]), because that read is the stream's work and no client call is
//! made for it either. Every event of this service's own logging is written by one writer
//! ([`report_events`]).
//!
//! The events go into the store CloudWatch Logs' own readers answer from — that service's
//! record types, through its own ceilings — so a delivery error and `GetLogEvents` /
//! `FilterLogEvents` cannot disagree. They do not travel over `PutLogEvents`: this is the
//! service publishing about its own work, not a client ingesting log events.
//!
//! ## Lock order
//!
//! Only the CloudWatch Logs store is locked here, and only after this service's own store has
//! been released by the delivery that calls it ([`super::deliver_due`]) — the same order the
//! object write takes, so no two stores are ever locked at once.

use std::time::SystemTime;

use ::service_com_amazonaws_cloudwatchlogs_logs_20140328::state as logs;

use crate::ops::types::CloudWatchLoggingOptions;

/// The `errorCode` and message of ONE condition a delivery failed on.
///
/// Firehose publishes a fixed code per condition, with the message that code states; the
/// variable parts of an event are the stream, the destination and the version, which the
/// event document carries beside this ([`error_event`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestinationError {
    /// The `errorCode` the event names, in the `<destination service>.<condition>` form
    /// Firehose publishes these under.
    pub error_code: &'static str,
    /// What that code states, as the event's `message`.
    pub message: &'static str,
}

/// The destination's role is not allowed to write the object: Firehose delivers under the
/// role the destination's `RoleARN` names, so a role whose permissions do not allow the write
/// cannot make it.
pub const S3_ACCESS_DENIED: DestinationError = DestinationError {
    error_code: "S3.AccessDenied",
    message: "Access was denied. Ensure that the trust policy for the provided IAM role \
              allows Firehose to assume the role, and the access policy allows access to \
              the S3 bucket.",
};

/// The bucket the destination's `BucketARN` names does not exist, so there is nothing to
/// write the delivery into. The message is Amazon S3's own for that condition, which is what
/// the delivery was answered with.
pub const S3_NO_SUCH_BUCKET: DestinationError = DestinationError {
    error_code: "S3.NoSuchBucket",
    message: "The specified bucket does not exist",
};

/// Where a destination's failed deliveries are reported: the log group and log stream its
/// `CloudWatchLoggingOptions` name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DestinationLogging {
    /// `CloudWatchLoggingOptions$LogGroupName`, "the CloudWatch group name for logging".
    pub log_group: String,
    /// `CloudWatchLoggingOptions$LogStreamName`, "the CloudWatch log stream name for
    /// logging".
    pub log_stream: String,
}

impl DestinationLogging {
    /// Where `options` report this destination's failed deliveries, or `None` when they
    /// report none.
    ///
    /// Nothing is reported unless the options are switched on — "Enables or disables
    /// CloudWatch logging" (`CloudWatchLoggingOptions$Enabled`) — and unless they name BOTH
    /// the group and the stream the events go to, each of which "is required if CloudWatch
    /// logging is enabled" (`LogGroupName`, `LogStreamName`): an option set naming no
    /// destination for them names no place a reader could find them in.
    #[must_use]
    pub fn of(options: Option<&CloudWatchLoggingOptions>) -> Option<Self> {
        let options = options.filter(|options| options.enabled == Some(true))?;
        let log_group = options.log_group_name.clone().filter(|name| !name.is_empty())?;
        let log_stream = options
            .log_stream_name
            .clone()
            .filter(|name| !name.is_empty())?;
        Some(Self {
            log_group,
            log_stream,
        })
    }
}

/// ONE failed delivery, as the destination's logging reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryErrorReport {
    /// Where it is reported.
    pub logging: DestinationLogging,
    /// The destination it was going to, by the ARN the configuration named it with — the
    /// event's `destination`.
    pub destination: String,
    /// The condition it failed on.
    pub error: DestinationError,
}

/// The event document one failed delivery is written as.
///
/// The members Firehose publishes for a delivery error: the stream the records were put on,
/// the destination they were going to, the stream's `VersionId` at the time of the delivery,
/// the condition's message and its `errorCode`. Every variable part is read from the stream
/// and from the destination configuration in force — none of it is fixed text.
#[must_use]
fn error_event(stream_arn: &str, version_id: u64, report: &DeliveryErrorReport) -> String {
    ::serde_json::json!({
        "deliveryStreamARN": stream_arn,
        "destination": report.destination,
        "deliveryStreamVersionId": version_id,
        "message": report.error.message,
        "errorCode": report.error.error_code,
    })
    .to_string()
}

/// The event document a failure to READ the stream's configured source is published as.
///
/// The same members a failed delivery's document carries, minus the destination: a source
/// read that failed never reached one, so there is no destination to name — what the event
/// states is the stream the read was for, its `VersionId`, the condition's `errorCode` and
/// the message that code states.
#[must_use]
pub fn source_error_event(
    stream_arn: &str,
    version_id: u64,
    error_code: &str,
    message: &str,
) -> String {
    ::serde_json::json!({
        "deliveryStreamARN": stream_arn,
        "deliveryStreamVersionId": version_id,
        "message": message,
        "errorCode": error_code,
    })
    .to_string()
}

/// ONE log event a stream's `CloudWatchLoggingOptions` report, and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedEvent {
    /// Where it is reported.
    pub logging: DestinationLogging,
    /// The event document, as the stream publishes it ([`source_error_event`]).
    pub message: String,
}

/// Write one log event per report of `reports` into the group and stream each names.
///
/// The documents are rendered from the stream and the destination configuration in force
/// ([`error_event`]) and then written by the one writer every event of this service's own
/// logging goes through ([`report_events`]).
pub fn report_delivery_errors<Eng: Send + Sync + 'static>(
    engine: &Eng,
    region: &str,
    stream_arn: &str,
    version_id: u64,
    reports: &[DeliveryErrorReport],
    now: SystemTime,
) {
    let events: Vec<ReportedEvent> = reports
        .iter()
        .map(|report| ReportedEvent {
            logging: report.logging.clone(),
            message: error_event(stream_arn, version_id, report),
        })
        .collect();
    report_events(engine, region, events, now);
}

/// Write each event of `events` into the group and stream its own options name.
///
/// `region` is the Region the reporting stream lives in, so a group or stream this has to
/// open carries the ARN its own reader reports for it. A destination's configured group or
/// stream that the account does not hold yet is OPENED here: the configuration says where the
/// stream's delivery errors go, and a destination a reader cannot find is a channel nothing
/// reaches — exactly what enabling these options is for.
///
/// Every factor a caller can grow is admitted against the OWNING service's own ceiling before
/// anything is written: how many groups that store holds ([`logs::MAX_LOG_GROUPS`]), how many
/// streams one group holds ([`logs::MAX_STREAMS_PER_GROUP`], the ceiling its own
/// `CreateLogStream` admits one against) and how much one stream retains (its own
/// `enforce_storage_ceiling`), so the events a retried delivery writes are bounded by that
/// store rather than by the attempts made.
pub fn report_events<Eng: Send + Sync + 'static>(
    engine: &Eng,
    region: &str,
    events: Vec<ReportedEvent>,
    now: SystemTime,
) {
    if events.is_empty() {
        return;
    }
    let Some(state) = logs::service_state(engine) else {
        ::tracing::warn!(
            "the log store is not reachable from this engine, so a delivery error was not \
             reported"
        );
        return;
    };
    let timestamp = epoch_millis(now);
    let mut store = state.lock();
    for report in events {
        let now_ms = logs::now_ms();
        if !store.has_log_group(region, &report.logging.log_group)
            && store.log_groups.len() >= logs::MAX_LOG_GROUPS
        {
            ::tracing::warn!(
                log_group = %report.logging.log_group,
                "the log store is at capacity, so a delivery error was not reported"
            );
            continue;
        }
        // The data identifiers the data protection policies in force for the group name: such
        // a policy masks what is ingested into the group, by whichever path the events
        // arrive.
        let data_identifiers = store
            .log_group(region, &report.logging.log_group)
            .map(|group| store.data_protection_identifiers_for(group))
            .unwrap_or_default();
        let message = report.message;
        // The customer managed key the destination group is associated with, under which the
        // data it takes in is encrypted — by whichever path the events arrive.
        let ingest_kms_key_id = store
            .log_group(region, &report.logging.log_group)
            .and_then(|group| group.kms_key_id.clone());
        // The transformer in force for the destination group transforms what that group takes
        // in — by whichever path the events arrive — so a reported event is stored with the
        // fields that pipeline produced from it, like any other ingested event.
        let transformer = store
            .log_group(region, &report.logging.log_group)
            .map(|group| logs::active_transformer::pipeline(&store, group))
            .unwrap_or_default();
        let event = logs::StoredEvent {
            timestamp,
            masked_message: logs::data_protection::masked(&message, &data_identifiers),
            transformed_message: transformer.transform(&message),
            message,
            ingestion_time: now_ms,
            ingestion_seq: store.take_ingestion_seq(),
            ingest_kms_key_id,
        };
        let group = store
            .log_groups
            .entry(logs::RegionalKey::new(region, &report.logging.log_group))
            .or_insert_with(|| logs::LogGroupRecord::new(region, &report.logging.log_group, now_ms));
        if !group.streams.contains_key(&report.logging.log_stream)
            && group.streams.len() >= logs::MAX_STREAMS_PER_GROUP
        {
            ::tracing::warn!(
                log_group = %report.logging.log_group,
                log_stream = %report.logging.log_stream,
                "the log group already holds the maximum number of streams, so a delivery \
                 error was not reported"
            );
            continue;
        }
        let stream = group
            .streams
            .entry(report.logging.log_stream.clone())
            .or_insert_with(|| {
                logs::LogStreamRecord::new(
                    region,
                    &report.logging.log_group,
                    &report.logging.log_stream,
                    now_ms,
                )
            });
        stream.events.push(event);
        // The stream is kept in `(timestamp, ingestion_seq)` order, which is the order its
        // reader pages it in; only an event that predates what is already there needs the
        // sort, which this leaves to the owning service's own comparison.
        stream.events.sort_by_key(logs::StoredEvent::key);
        stream.enforce_storage_ceiling();
        stream.refresh_event_times();
        stream.last_ingestion_time = Some(now_ms);
    }
}

/// `at` as the epoch milliseconds a log event's `timestamp` is counted in.
fn epoch_millis(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since_epoch| i64::try_from(since_epoch.as_millis()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RULE: a destination reports its failed deliveries only where its
    /// `CloudWatchLoggingOptions` are switched on AND name both the group and the stream the
    /// events go to.
    #[test]
    fn the_options_decide_whether_a_failure_is_reported_at_all() {
        let options = |enabled: Option<bool>, group: Option<&str>, stream: Option<&str>| {
            Some(CloudWatchLoggingOptions {
                enabled,
                log_group_name: group.map(str::to_string),
                log_stream_name: stream.map(str::to_string),
            })
        };
        let reported = Some(DestinationLogging {
            log_group: "/aws/kinesisfirehose/stream".to_string(),
            log_stream: "DestinationDelivery".to_string(),
        });
        // (case, the configured options, where failures are reported)
        let rows = [
            ("no options at all", None, None),
            (
                "options that are switched off",
                options(
                    Some(false),
                    Some("/aws/kinesisfirehose/stream"),
                    Some("DestinationDelivery"),
                ),
                None,
            ),
            (
                "options whose Enabled is absent",
                options(
                    None,
                    Some("/aws/kinesisfirehose/stream"),
                    Some("DestinationDelivery"),
                ),
                None,
            ),
            (
                "options naming no log group",
                options(Some(true), None, Some("DestinationDelivery")),
                None,
            ),
            (
                "options naming no log stream",
                options(Some(true), Some("/aws/kinesisfirehose/stream"), None),
                None,
            ),
            (
                "options naming an empty log stream",
                options(Some(true), Some("/aws/kinesisfirehose/stream"), Some("")),
                None,
            ),
            (
                "options naming both",
                options(
                    Some(true),
                    Some("/aws/kinesisfirehose/stream"),
                    Some("DestinationDelivery"),
                ),
                reported.clone(),
            ),
        ];
        for (case, configured, expected) in rows {
            let read = DestinationLogging::of(configured.as_ref());
            assert_eq!(
                read, expected,
                "case {case:?}: expected {expected:?}, got {read:?}"
            );
        }
    }

    /// RULE: the event document names the stream, the destination and the stream's version
    /// the delivery was attempted under, beside the condition's own code and message.
    #[test]
    fn the_event_document_names_the_stream_the_destination_and_the_condition() {
        let report = DeliveryErrorReport {
            logging: DestinationLogging {
                log_group: "/aws/kinesisfirehose/stream".to_string(),
                log_stream: "DestinationDelivery".to_string(),
            },
            destination: "arn:aws:s3:::archive".to_string(),
            error: S3_ACCESS_DENIED,
        };
        let stream_arn = format!(
            "arn:aws:firehose:us-east-1:{}:deliverystream/archiver",
            ::engine::emulator_account_id()
        );
        for (case, version_id) in [("the stream's first version", 1u64), ("a later one", 7)] {
            let document: ::serde_json::Value =
                ::serde_json::from_str(&error_event(&stream_arn, version_id, &report))
                    .expect("the event document is JSON");
            let expected = ::serde_json::json!({
                "deliveryStreamARN": stream_arn,
                "destination": "arn:aws:s3:::archive",
                "deliveryStreamVersionId": version_id,
                "message": S3_ACCESS_DENIED.message,
                "errorCode": "S3.AccessDenied",
            });
            assert_eq!(
                document, expected,
                "case {case:?}: expected {expected}, got {document}"
            );
        }
    }
}
