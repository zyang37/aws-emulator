// SPDX-License-Identifier: CC0-1.0

//! @op PutLogEvents
//! Implemented: admits each event of the batch against the clock-relative ingestion
//! window, appends only the admitted ones to the named stream in the shared store,
//! stamping each with an ingestion time, reports the refused ones in
//! `rejectedLogEventsInfo`, and mints the stream's next sequence token. Every event it
//! stores also publishes the CloudWatch metric data the log group's metric filters extract
//! from it ([`crate::state::metric_filters`]) and the metrics an Embedded Metric Format
//! message declares ([`crate::state::emf`]), is DELIVERED to the destination of every
//! subscription filter of its log group whose `filterPattern` matches it
//! ([`crate::state::subscription_delivery`]) — matched against, and delivered as, the
//! TRANSFORMED version of the event ([`crate::state::transformer`]) for a filter that
//! applies on transformed logs, with what each delivery forwarded or failed published as the
//! service's own `AWS/Logs` metric data — and is evaluated against the Contributor
//! Insights rules collecting from the log group
//! (`service_com_amazonaws_cloudwatch_graniteserviceversion20100801::state::insight_rules`).
//! Each stored event is also STREAMED to every open Live Tail session tailing its log group
//! whose selection admits it ([`crate::state::live_tail`]), which is what makes a session
//! carry the events ingested while it was open and only those.
//! Each accepted batch also publishes what the log group took IN — the count of the stored
//! events and their uncompressed bytes — as the service's own `AWS/Logs` metric data.
//! A stored event the log group's DATA PROTECTION POLICY finds sensitive data in is stored
//! with that data masked ([`crate::state::data_protection`]) AND recorded as an audit finding
//! in the log group the policy's Audit action names as its findings destination
//! ([`crate::state::audit_findings`]) — the two halves of one policy, on one ingestion.
//! This is the ONLY file to touch for this operation.
//!
//! THE INGESTION WINDOW is per event, not per batch: an event more than
//! [`MAX_EVENT_FUTURE_MS`] in the future, older than [`MAX_EVENT_AGE_MS`], or preceding
//! the log group's retention period is not stored — so it is not readable, does not move
//! the stream's event-time summary and does not count towards the volume the log group
//! holds — and the batch's remaining events are processed as usual. The BATCH
//! constraints are the other half and are not reported that way: a batch out of
//! chronological order, one carrying an event over the per-event size limit, one whose
//! counted size exceeds [`MAX_BATCH_BYTES`], and one whose in-window events span more than
//! [`MAX_BATCH_SPAN_MS`] are each refused WHOLE with `InvalidParameterException`, storing
//! none of their events.
//!
//! EMULATOR POLICY, stated here because it is visible to a client: a log stream holds at
//! most [`crate::state::MAX_STREAM_EVENTS`] events and [`crate::state::MAX_STREAM_BYTES`]
//! of message bytes. Every admitted event is accepted, and the OLDEST events are
//! discarded to stay inside that ceiling — the same thing a caller observes when the real
//! service deletes events that have passed a log group's retention period, except that
//! the ceiling here is a size rather than an age, because this emulator holds its state
//! in memory. Only the discarded events become unreadable; nothing else about the call
//! changes. An ingested batch moves no `storedBytes` figure of its own: that member reports
//! what the log group's metering last measured ([`crate::state::LOG_GROUP_METERING_INTERVAL_MS`]),
//! and the next pass measures whatever is still held then.
//!
//! A 501 from this operation means "nobody has written it yet", never "the emulator is
//! broken". Replace the `Err(..)` in [`PutLogEvents::handle`] with real behaviour and
//! delete the SCAFFOLDED marker line above; that line is the machine-readable record of
//! which operations are still stubs (`grep -rl '^//! SCAFFOLDED, NOT IMPLEMENTED:' */src/ops/`),
//! so leaving it on an implemented operation under-reports progress.
//!
//! ## Shape of an operation
//!
//! Each operation is a struct that owns the shared engine and implements
//! [`smithy_server_runtime::Operation`]. The framework constructs one per service via
//! `PutLogEvents::new(engine)` and drives it through the centralized request walk:
//! deserialize → validate → `handle` → serialize. You write ONLY the `handle` body.
//!
//! ## Reaching this service's state
//!
//! The engine is held on `self` (constructor-injected), NOT passed per request — so
//! engine access is guaranteed by the time any request runs. Reach the store through
//! [`crate::state::service_state`] and read and write it through the guard it hands back:
//!
//! ```ignore
//!     let state = crate::state::service_state(&*self.engine)
//!         .ok_or(/* a modelled server error */)?;
//!     state.lock().your_field = /* ... */;
//! ```
//!
//! `ctx` ([`smithy_server_runtime::OperationContext`]) carries request metadata only —
//! headers, URI, method, and anything middleware placed in `ctx.parts().extensions`.
//! The engine is NOT reached through `ctx`.
//!
//! @generated by the emulator core scaffold op-stub generator.
//! Shared types live in `super::types`; the error channel in `crate::scaffolded`.
//!
//! ---
//!
//! # Modeled contract for `PutLogEvents`
//!
//! What AWS documents for this operation, from this service's Smithy model. HTML is
//! stripped and long entries are clipped at ` …`. For the FULL text of any one item,
//! ask the model rather than reading the raw JSON:
//!
//! ```text
//! smithy_query(query="doc",shape="<Shape>",member="<Member>",model_path="services/service-com-amazonaws-cloudwatchlogs-logs-20140328/smithy-model/com-amazonaws-cloudwatchlogs-logs-20140328.json")
//! ```
//!
//! Uploads a batch of log events to the specified log stream. The sequence token is now
//! ignored in PutLogEvents actions. PutLogEvents actions are always accepted and never
//! return InvalidSequenceTokenException or DataAlreadyAcceptedException even if the
//! sequence token is not valid. You can use parallel PutLogEvents actions on the same log
//! stream. The batch of events must satisfy the following constraints: The maximum batch
//! size is 1,048,576 bytes. This size is calculated as the sum of all event messages in
//! UTF-8, plus 26 bytes for each log event. Events more than 2 hours in the future are
//! rejected while processing remaining valid events. Events older than 14 days or preceding
//! the log group's retention period are rejected while processing remaining valid events.
//! The log events in the batch must be in chronological order by their timestamp. The
//! timestamp is the time that the event occurred, expressed as the number of milliseconds
//! after Jan 1, 1970 00:00:00 UTC. (In Amazon Web Services Tools for PowerShell and the
//! Amazon Web Services SDK for .NET, the timestamp is specified in .NET format:
//! yyyy-mm-ddThh:mm:ss. For example, 2017-09-15T13:45:30.) A batch of log events in a
//! single request must be in a chronological order. Otherwise, the operation fails. Each
//! log event can be no larger than 1 MB. The maximum number of log events in a batch is
//! 10,000. For valid events (within 14 days in the past to 2 hours in future), the time
//! span in a single batch cannot exceed 24 hours. Otherwise, the operation fails. The quota
//! of five requests per second per log stream has been removed. Instead, PutLogEvents
//! actions are throttled based on a per-second per-account quota. You can request an
//! increase to the per-second throttling quota by using the Service Quotas service. If a
//! call to PutLogEvents returns "UnrecognizedClientException" the most likely cause is a
//! non-valid Amazon Web Services access key ID or secret key.
//!
//! ## Input
//!
//! * `entity` (Entity) — The entity associated with the log events.
//! * `logEvents` (InputLogEvents, len 1..10000) **required** — The log events.
//! * `logGroupName` (LogGroupName, len 1..512, pattern ^[\.\-_/#A-Za-z0-9]+$) **required** —
//!   The name of the log group.
//! * `logStreamName` (LogStreamName, len 1..512, pattern ^[^:*]*$) **required** — The name of
//!   the log stream.
//! * `sequenceToken` (SequenceToken, len 1..) — The sequence token obtained from the response
//!   of the previous PutLogEvents call. The sequenceToken parameter is now ignored in
//!   PutLogEvents actions. PutLogEvents actions are now accepted and never return
//!   InvalidSequenceTokenException or DataAlreadyAcceptedException even if the sequence token
//!   is not valid.
//!
//! ## Output
//!
//! * `nextSequenceToken` (SequenceToken, len 1..) — The next sequence token. This field has
//!   been deprecated. The sequence token is now ignored in PutLogEvents actions. PutLogEvents
//!   actions are always accepted even if the sequence token is not valid. You can use
//!   parallel PutLogEvents actions on the same log stream and you do not need to wait for the
//!   response of a previous PutLogEvents action to obtain the nextSequenceToken value.
//! * `rejectedEntityInfo` (RejectedEntityInfo) — Information about why the entity is rejected
//!   when calling PutLogEvents. Only returned when the entity is rejected. When the entity is
//!   rejected, the events may still be accepted.
//! * `rejectedLogEventsInfo` (RejectedLogEventsInfo) — The rejected events.
//!
//! ## Errors
//!
//! * `DataAlreadyAcceptedException` (HTTP 400) — The event was already logged. PutLogEvents
//!   actions are now always accepted and never return DataAlreadyAcceptedException regardless
//!   of whether a given batch of log events has already been accepted.
//! * `InvalidParameterException` (HTTP 400) — A parameter is specified incorrectly.
//! * `InvalidSequenceTokenException` (HTTP 400) — The sequence token is not valid. You can
//!   get the correct sequence token in the expectedSequenceToken field in the
//!   InvalidSequenceTokenException message. PutLogEvents actions are now always accepted and
//!   never return InvalidSequenceTokenException regardless of receiving an invalid sequence
//!   token.
//! * `ResourceNotFoundException` (HTTP 400) — The specified resource does not exist.
//! * `ServiceUnavailableException` (HTTP 500) — The service cannot complete the request.
//! * `UnrecognizedClientException` (HTTP 400) — The most likely cause is an Amazon Web
//!   Services access key ID or secret key that's not valid.

#[allow(unused_imports)]
use super::types::*;

// `#[operation_error]` below expands to an invocation of the LOCAL declarative
// `smithy!` macro, which this line is what emits into the module. Without it the
// expansion fails with `cannot find macro 'smithy' in this scope` and the
// `PutLogEventsError` enum is never produced.
smithy_macros::smithy_model!("smithy-model/com-amazonaws-cloudwatchlogs-logs-20140328.json");

// The operation's MODELED errors. `#[operation_error]` accepts only variants the
// model declares for this operation, so the scaffold's `NotImplemented` cannot live
// here — hence the `PutLogEventsError` alias below. An operation that models no errors
// generates an UNINHABITED enum here, which is correct and expected: there is nothing
// to construct until the model says otherwise.
#[smithy_macros::operation_error("com.amazonaws.cloudwatchlogs#PutLogEvents")]
#[derive(Debug)]
pub enum PutLogEventsErrorModeled {
    DataAlreadyAcceptedException(DataAlreadyAcceptedException),
    InvalidParameterException(InvalidParameterException),
    InvalidSequenceTokenException(InvalidSequenceTokenException),
    ResourceNotFoundException(ResourceNotFoundException),
    ServiceUnavailableException(ServiceUnavailableException),
    UnrecognizedClientException(UnrecognizedClientException),
}

/// This operation's error channel, as the generated `impl Operation` names it
/// (`crate::ops::put_log_events::PutLogEventsError`). Wrapping the modeled enum is what
/// lets a scaffolded operation answer 501 for one whose model declares no errors at all.
pub type PutLogEventsError = crate::scaffolded::Scaffolded<PutLogEventsErrorModeled>;

/// Lets `?` and `.into()` lift a modeled failure into the error channel, so an
/// implemented handler writes `Err(SomeModeledError.into())` rather than naming the
/// wrapper variant. See `crate::scaffolded` for how to drop the wrapper entirely once
/// this operation is implemented.
impl From<PutLogEventsErrorModeled> for PutLogEventsError {
    fn from(modeled: PutLogEventsErrorModeled) -> Self {
        crate::scaffolded::Scaffolded::Modeled(modeled)
    }
}

/// The largest batch `PutLogEvents` accepts: "The maximum batch size is 1,048,576
/// bytes. This size is calculated as the sum of all event messages in UTF-8, plus 26
/// bytes for each log event."
const MAX_BATCH_BYTES: i64 = 1_048_576;

/// The largest single event: "Each log event can be no larger than 1 MB." The one number
/// every member carrying a log event message is held to, so it lives beside the rest of
/// this service's quotas ([`crate::state::MAX_LOG_EVENT_BYTES`]).
const MAX_EVENT_BYTES: i64 = crate::state::MAX_LOG_EVENT_BYTES;

/// Milliseconds in one day, the unit a log group's `retentionInDays` is expressed in.
const MILLIS_PER_DAY: i64 = 24 * 60 * 60 * 1_000;

/// How far into the past an event's timestamp may reach and still be ingested, from this
/// operation's documented batch constraints: "Events older than 14 days or preceding the
/// log group's retention period are rejected while processing remaining valid events."
const MAX_EVENT_AGE_MS: i64 = 14 * MILLIS_PER_DAY;

/// How far into the future an event's timestamp may reach and still be ingested, from
/// this operation's documented batch constraints: "Events more than 2 hours in the future
/// are rejected while processing remaining valid events."
const MAX_EVENT_FUTURE_MS: i64 = 2 * 60 * 60 * 1_000;

/// The widest span a single batch's in-window events may cover, from this operation's
/// documented batch constraints: "For valid events (within 14 days in the past to 2 hours
/// in future), the time span in a single batch cannot exceed 24 hours. Otherwise, the
/// operation fails."
const MAX_BATCH_SPAN_MS: i64 = MILLIS_PER_DAY;

/// The sentence CloudWatch Logs refuses a batch over [`MAX_BATCH_SPAN_MS`] with: a constant
/// statement about the request as a whole, naming no event of it — the same shape as the
/// chronological-order refusal, which is the other constraint on the batch rather than on
/// one of its events.
const BATCH_SPAN_MESSAGE: &str =
    "The batch of log events in a single PutLogEvents request cannot span more than 24 hours.";

/// What the ingestion window says about one event of a batch.
///
/// The window is clock-relative, so it is decided once per batch against the single
/// ingestion instant the whole batch is stamped with. Each refusal maps to one member of
/// the modelled `RejectedLogEventsInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Older than the ingestion horizon ([`MAX_EVENT_AGE_MS`]) —
    /// `tooOldLogEventEndIndex`.
    TooOld,
    /// Inside the ingestion horizon, but before the log group's retention period —
    /// `expiredLogEventEndIndex`.
    Expired,
    /// Inside the window: stored, readable, and counted in what the group holds.
    Accepted,
    /// Further ahead of the clock than [`MAX_EVENT_FUTURE_MS`] —
    /// `tooNewLogEventStartIndex`.
    TooNew,
}

/// Admit one event against the ingestion window of a log group whose retention is
/// `retention_in_days` (`None` for a group that never expires its events).
fn admit(timestamp: i64, now: i64, retention_in_days: Option<i32>) -> Admission {
    if timestamp > now.saturating_add(MAX_EVENT_FUTURE_MS) {
        return Admission::TooNew;
    }
    // The age horizon is checked BEFORE the retention period because it is the
    // service-wide bound on how old an ingested event may be; a retention period only
    // narrows it further. So an event older than the horizon is `TooOld` whatever the
    // group's retention is, and `Expired` is reserved for the events the retention
    // period alone refuses.
    if timestamp < now.saturating_sub(MAX_EVENT_AGE_MS) {
        return Admission::TooOld;
    }
    // A retention period shorter than the ingestion horizon is the binding one: an event
    // that precedes it would be deleted the moment it landed, so it is not ingested.
    let before_retention = retention_in_days.is_some_and(|days| {
        timestamp < now.saturating_sub(i64::from(days).saturating_mul(MILLIS_PER_DAY))
    });
    if before_retention {
        Admission::Expired
    } else {
        Admission::Accepted
    }
}

/// An index of the input batch as `RejectedLogEventsInfo` reports it.
fn log_event_index(index: usize) -> i32 {
    i32::try_from(index).unwrap_or(i32::MAX)
}

/// The span between the oldest and the newest event of `events` that the ingestion window
/// ADMITS the request to carry, or `None` when the window refuses every event of the batch.
///
/// Admitted here means inside the window's clock-relative bounds — neither
/// [`Admission::TooOld`] nor [`Admission::TooNew`] — which is the set the batch-span
/// constraint is stated over ("for valid events (within 14 days in the past to 2 hours in
/// future), the time span in a single batch cannot exceed 24 hours"). An event the
/// retention period alone refuses is one of them: it is inside those bounds.
fn span_of_valid_events(events: &[InputLogEvent], admissions: &[Admission]) -> Option<i64> {
    let mut oldest: Option<i64> = None;
    let mut newest: Option<i64> = None;
    for (event, admission) in events.iter().zip(admissions) {
        if matches!(admission, Admission::TooOld | Admission::TooNew) {
            continue;
        }
        oldest = Some(oldest.map_or(event.timestamp, |held: i64| held.min(event.timestamp)));
        newest = Some(newest.map_or(event.timestamp, |held: i64| held.max(event.timestamp)));
    }
    Some(newest?.saturating_sub(oldest?))
}

/// The `PutLogEvents` operation.
///
/// Owns the shared engine (the constructor seam) and implements
/// [`smithy_server_runtime::Operation`]. Generic over the engine type `Eng`, so this
/// crate names no concrete engine type: a migrated service that needs state picks a
/// concrete engine where it mounts the service, not here.
pub struct PutLogEvents<Eng> {
    engine: ::std::sync::Arc<Eng>,
}

impl<Eng> PutLogEvents<Eng> {
    /// Construct the operation from the shared engine. INFALLIBLE — the engine is a
    /// construction-time dependency, so engine access is guaranteed by the time any
    /// request runs. Called by the generated `EmulatedService::new(engine)` constructor.
    pub fn new(engine: ::std::sync::Arc<Eng>) -> Self {
        Self { engine }
    }
}

impl<Eng: ::std::marker::Send + ::std::marker::Sync + 'static> smithy_server_runtime::Operation
    for PutLogEvents<Eng>
{
    type Input = PutLogEventsInput;
    type Output = PutLogEventsOutput;
    type Error = PutLogEventsError;

    const NAME: &'static str = "PutLogEvents";
    const INPUT_SCHEMA: &'static ::aws_smithy_schema::Schema = super::types::PUT_LOG_EVENTS_INPUT_SCHEMA;
    const OUTPUT_SCHEMA: &'static ::aws_smithy_schema::Schema = super::types::PUT_LOG_EVENTS_OUTPUT_SCHEMA;
    const SUCCESS_STATUS: u16 = 200u16;

    async fn handle(
        &self,
        input: Self::Input,
        ctx: &smithy_server_runtime::OperationContext<'_>,
    ) -> Result<Self::Output, Self::Error> {
        // `ctx` carries request metadata: the Region the credential scope names, which is
        // the Region whose log group the batch is written into and where a subscription
        // filter's destination is reached when the destination's own ARN names no Region.
        let region = crate::state::request_region(ctx.parts());
        self.handle_in_region(input, ctx, &region).await
    }
}

impl<Eng: ::std::marker::Send + ::std::marker::Sync + 'static> PutLogEvents<Eng> {
    /// [`smithy_server_runtime::Operation::handle`], writing into the log group `region`
    /// holds under the input's name — for a seam whose request names its Region some other
    /// way than a SigV4 credential scope (the bearer-token HTTP ingestion endpoints,
    /// [`crate::service::http_ingestion`]).
    pub(crate) async fn handle_in_region(
        &self,
        input: PutLogEventsInput,
        ctx: &smithy_server_runtime::OperationContext<'_>,
        region: &str,
    ) -> Result<PutLogEventsOutput, PutLogEventsError> {
        // The ingestion itself holds the store's guard, so it is done in a SYNCHRONOUS
        // step ([`PutLogEvents::ingest`]) and the guard is gone by the time the deliveries
        // it resolved are handed over below: a lock guard must not be held across an
        // in-process call into another service.
        let (output, deliveries) = self.ingest(&input, region)?;
        // A stored event is also what a SUBSCRIPTION FILTER of this log group delivers:
        // "you can subscribe to a real-time stream of log events ingested through
        // PutLogEvents and have them delivered to a specific destination"
        // (`PutSubscriptionFilter`).
        crate::state::subscription_delivery::deliver(&*self.engine, ctx, region, deliveries)
            .await;
        Ok(output)
    }
    /// Admit the batch and store what it admits, answering the operation's output together
    /// with the subscription-filter envelopes the stored events owe.
    ///
    /// SYNCHRONOUS on purpose: every read and write of the log store happens here, so the
    /// store's guard cannot outlive this call and no in-process call to another service is
    /// made while it is held.
    fn ingest(
        &self,
        input: &PutLogEventsInput,
        region: &str,
    ) -> Result<
        (
            PutLogEventsOutput,
            Vec<crate::state::subscription_delivery::Delivery>,
        ),
        PutLogEventsError,
    > {
        // One input member is deliberately accepted and not stored: `sequenceToken`, which
        // the model states "is now ignored in PutLogEvents actions", which are "accepted and
        // never return InvalidSequenceTokenException or DataAlreadyAcceptedException even if
        // the sequence token is not valid".
        let _ = &input.sequence_token;
        // The request's `entity` is telemetry metadata about what produced the events rather
        // than part of them, so it is READ here and never stored: an entity this service
        // cannot read costs the batch nothing and is reported back as the rejection it is
        // ([`crate::state::entity_rejection`]), and one it can read adds no member to the
        // response. Storing it belongs with the operation that reads it back, and none of
        // this service's does.
        let rejected_entity_info = crate::state::entity_rejection::rejection(input.entity.as_ref());

        let state = crate::state::service_state(&*self.engine).ok_or_else(|| {
            PutLogEventsError::from(PutLogEventsErrorModeled::ServiceUnavailableException(
                ServiceUnavailableException {
                    message: Some("the log store is unavailable".to_string()),
                },
            ))
        })?;
        let mut store = state.lock();

        let invalid = |message: String| {
            PutLogEventsError::from(PutLogEventsErrorModeled::InvalidParameterException(
                InvalidParameterException {
                    message: Some(message),
                },
            ))
        };

        // Resolve the target BEFORE anything else: an unknown group or stream is the
        // more specific client error, and resolution must not consume ingestion
        // sequence numbers. The group's retention period is read here too, because it is
        // one half of the ingestion window applied below.
        let retention_in_days = match store.log_group(region, &input.log_group_name) {
            None => {
                return Err(PutLogEventsErrorModeled::ResourceNotFoundException(
                    ResourceNotFoundException {
                        message: Some(crate::state::resource_not_found_message("log group")),
                    },
                )
                .into())
            }
            Some(group) if !group.streams.contains_key(&input.log_stream_name) => {
                return Err(PutLogEventsErrorModeled::ResourceNotFoundException(
                    ResourceNotFoundException {
                        message: Some(crate::state::resource_not_found_message("log stream")),
                    },
                )
                .into())
            }
            Some(group) => group.retention_in_days,
        };
        // The customer managed key this group is associated with RIGHT NOW, which is the key
        // the events of this batch are encrypted under: `AssociateKmsKey` binds a key to the
        // data a group takes in from then on and re-keys nothing already stored, so the
        // binding belongs to each event this call stores
        // ([`crate::state::event_key_access`]) rather than to the group.
        let ingest_kms_key_id = store
            .log_group(region, &input.log_group_name)
            .and_then(|group| group.kms_key_id.clone());
        // Whether this group's Embedded Metric Format events publish metrics is a question
        // about the ACCOUNT's metric extraction policies and this group, answered here —
        // before anything is written — so the answer is the one that held when the batch
        // arrived.
        let extract_emf_metrics = store
            .log_group(region, &input.log_group_name)
            .is_some_and(|group| store.emf_extraction_enabled_for(group));
        // The log group's METRIC FILTERS are read — and their patterns parsed — here for the
        // same reason: the filters this batch is extracted through are the ones the group was
        // configured with when it arrived, and the parse belongs outside the per-event loop.
        let metric_filters = store
            .log_group(region, &input.log_group_name)
            .map(crate::state::metric_filters::CompiledFilters::of)
            .unwrap_or_default();
        // The TRANSFORMER in force for this group, prepared for the batch on the same rule:
        // "CloudWatch Logs performs the transformations at the time of log ingestion", so the
        // pipeline each event of this batch is transformed through is the one the group (or the
        // account policy selecting it) carried when the batch arrived
        // ([`crate::state::active_transformer`]), and a put, reconfiguration or
        // `DeleteTransformer` after this instant changes only what LATER batches are stored as.
        let ingest_transformer = store
            .log_group(region, &input.log_group_name)
            .map(|group| crate::state::active_transformer::pipeline(&store, group))
            .unwrap_or_default();
        // The DATA IDENTIFIERS the data protection policies in force for the group name are
        // read here for the same reason, and because masking is decided as the event is
        // stored: "sensitive data is detected and masked when it is ingested into the log
        // group", and "log events ingested into the log group before [the policy was set] are
        // not masked". A group no policy covers names none, so nothing of its events is
        // masked.
        let data_identifiers = store
            .log_group(region, &input.log_group_name)
            .map(|group| store.data_protection_identifiers_for(group))
            .unwrap_or_default();
        // The Audit half of the same policies: the log groups their Audit action sends
        // findings to, and the ARN of the group whose events are being audited — both read
        // here, under the guard the identifiers were read through, so an ingestion is audited
        // to the destinations the group was configured with when it arrived.
        let findings_destinations = store
            .log_group(region, &input.log_group_name)
            .map(|group| store.audit_findings_destinations_for(group))
            .unwrap_or_default();
        let audited_group_arn = store
            .log_group(region, &input.log_group_name)
            .map(|group| group.log_group_arn.clone())
            .unwrap_or_default();

        // The documented batch constraints, which bound what one request may store:
        // "The maximum batch size is 1,048,576 bytes. This size is calculated as the sum
        // of all event messages in UTF-8, plus 26 bytes for each log event", and "Each
        // log event can be no larger than 1 MB". (The maximum of 10,000 events per batch
        // is the modelled `len 1..10000`, already refused at the boundary.)
        //
        // The two bounds are applied to the two sizes the documentation states them over: the
        // per-event one to the event's MESSAGE ("each log event can be no larger than 1 MB"),
        // and the batch one to the COUNTED size, the sum of the messages plus the per-event
        // overhead that accounting rule charges ([`crate::state::EVENT_OVERHEAD_BYTES`]). Each
        // refusal reports the size the service counts for what it refused — for one event its
        // message plus that overhead — so the number a caller reads is the one AWS charges it
        // for. A message between the limit less the overhead and the limit itself therefore
        // passes the per-event bound and is refused by the batch bound, which is the only one
        // its counted size breaks.
        let mut batch_bytes: i64 = 0;
        for event in input.log_events.iter() {
            let message_bytes = i64::try_from(event.message.len()).unwrap_or(i64::MAX);
            let event_bytes = message_bytes.saturating_add(crate::state::EVENT_OVERHEAD_BYTES);
            if message_bytes > MAX_EVENT_BYTES {
                return Err(invalid(format!(
                    "Log event too large: {event_bytes} bytes exceeds limit of {MAX_EVENT_BYTES}"
                )));
            }
            batch_bytes = batch_bytes.saturating_add(event_bytes);
        }
        if batch_bytes > MAX_BATCH_BYTES {
            return Err(invalid(format!(
                "Upload too large: {batch_bytes} bytes exceeds limit of {MAX_BATCH_BYTES}"
            )));
        }
        // "The log events in the batch must be in chronological order by their
        // timestamp." The model's own doc is explicit that a batch out of order fails,
        // so the batch is refused rather than quietly reordered. The wording is the one
        // CloudWatch Logs answers this condition with: a constant sentence about the
        // request as a whole, naming no event of it.
        if input
            .log_events
            .windows(2)
            .any(|pair| pair[0].timestamp > pair[1].timestamp)
        {
            return Err(invalid(
                "Log events in a single PutLogEvents request must be in chronological order."
                    .to_string(),
            ));
        }

        // One ingestion instant for the whole batch: it is both the stamp every stored
        // event carries and the clock the ingestion window is measured against, so one
        // request admits its events against one instant.
        let ingestion_time = crate::state::now_ms();
        let admissions: Vec<Admission> = input
            .log_events
            .iter()
            .map(|event| admit(event.timestamp, ingestion_time, retention_in_days))
            .collect();
        // "For valid events (within 14 days in the past to 2 hours in future), the time
        // span in a single batch cannot exceed 24 hours. Otherwise, the operation fails."
        // A batch that breaks this is REFUSED WHOLE — it is a constraint on the request,
        // not a per-event admission — so it is judged here, before anything is stored, and
        // answered with the same shape of sentence the chronological-order constraint is:
        // a constant statement about the request, naming no event of it. The span is
        // measured over the events INSIDE the ingestion window, which is what the
        // parenthetical in that sentence names, so the events the window already refuses
        // cannot stretch it.
        let in_window_span = span_of_valid_events(&input.log_events, &admissions);
        if in_window_span.is_some_and(|span| span > MAX_BATCH_SPAN_MS) {
            return Err(invalid(BATCH_SPAN_MESSAGE.to_string()));
        }
        // The boundary indexes the model documents: "the index of the last log event that
        // is too old" (exclusive), the same for the expired run, and "the index of the
        // first log event that is too new" (inclusive). Each is read off the admissions
        // themselves rather than assuming where in the batch a class can fall.
        let too_old_log_event_end_index = admissions
            .iter()
            .rposition(|admission| *admission == Admission::TooOld)
            .map(|index| log_event_index(index + 1));
        let expired_log_event_end_index = admissions
            .iter()
            .rposition(|admission| *admission == Admission::Expired)
            .map(|index| log_event_index(index + 1));
        let too_new_log_event_start_index = admissions
            .iter()
            .position(|admission| *admission == Admission::TooNew)
            .map(log_event_index);
        // "The rejected events" — reported only when the batch actually had some, so a
        // fully accepted batch carries no `rejectedLogEventsInfo` at all.
        let rejected_log_events_info = (too_old_log_event_end_index.is_some()
            || expired_log_event_end_index.is_some()
            || too_new_log_event_start_index.is_some())
        .then_some(RejectedLogEventsInfo {
            too_new_log_event_start_index,
            too_old_log_event_end_index,
            expired_log_event_end_index,
        });

        // Only the admitted events are stored, each taking one sequence number from the
        // store's monotonic counter: the counter is what totally orders events that share
        // a timestamp and what the pagination cursors resume from. A refused event
        // consumes nothing, so it leaves no trace a reader could observe.
        let mut batch: Vec<crate::state::StoredEvent> =
            Vec::with_capacity(input.log_events.len());
        // The findings the audited events owe, one per stored event the policies found
        // sensitive data in. Collected here because the detection that decides the masked
        // version is the SAME detection the Audit half records, so the message is scanned
        // once.
        let mut findings: Vec<String> = Vec::new();
        for (event, admission) in input.log_events.iter().zip(&admissions) {
            if *admission != Admission::Accepted {
                continue;
            }
            let found = crate::state::data_protection::detected(&event.message, &data_identifiers);
            if !findings_destinations.is_empty() {
                findings.extend(crate::state::audit_findings::finding(
                    &audited_group_arn,
                    ingestion_time,
                    &found,
                ));
            }
            let ingestion_seq = store.take_ingestion_seq();
            batch.push(crate::state::StoredEvent {
                timestamp: event.timestamp,
                masked_message: crate::state::data_protection::masked_where(
                    &event.message,
                    &found,
                ),
                // The TRANSFORMED version this event is stored with, produced as it is
                // ingested: "CloudWatch Logs performs the transformations at the time of log
                // ingestion", and the ingested message stands beside it as `@message`.
                transformed_message: ingest_transformer.transform(&event.message),
                message: event.message.clone(),
                ingestion_time,
                ingestion_seq,
                ingest_kms_key_id: ingest_kms_key_id.clone(),
            });
        }
        let accepted_any = !batch.is_empty();
        // The messages that were actually STORED, each with its own timestamp: the events an
        // Embedded Metric Format document can be extracted from below. Taken whether or not
        // this group extracts them, because a suppressed document is still accounted for.
        let stored_messages: Vec<(i64, String)> = batch
            .iter()
            .map(|event| (event.timestamp, event.message.clone()))
            .collect();
        // The TRANSFORMED version each of those events was stored with, in the same order:
        // the version a metric filter configured with `applyOnTransformedLogs` extracts from,
        // taken from the event itself rather than transformed a second time here.
        let stored_transformed: Vec<Option<String>> = batch
            .iter()
            .map(|event| event.transformed_message.clone())
            .collect();
        // A fresh token on every accepted batch, minted from the same counter so it is
        // unique for the life of the store, and persisted on the stream below.
        let next_sequence_token = crate::state::mint_sequence_token(store.take_ingestion_seq());

        // The envelopes this batch owes the log group's SUBSCRIPTION FILTERS, resolved
        // here — before anything is written and under the same guard the filters were read
        // through — so a batch is fanned out through the filters the group held when it
        // arrived. The deliveries themselves are made below, with no guard held.
        let deliveries = crate::state::subscription_delivery::deliveries(
            &store,
            region,
            &input.log_group_name,
            &input.log_stream_name,
            &batch,
        );

        // An event this batch stores is also what an OPEN LIVE TAIL SESSION over this log
        // group streams: `StartLiveTail` "returns a stream of log events that have been
        // recently ingested in the log groups", so the batch is offered to the sessions
        // tailing the group here — under the same guard it is stored through, so the
        // sessions it reaches are the ones that were open when it was ingested — and each
        // session buffers the events its own selection admits.
        crate::state::live_tail::publish(
            &mut store,
            region,
            &input.log_group_name,
            &input.log_stream_name,
            &batch,
        );

        // Both lookups succeeded above under this same lock, so neither `else` arm is
        // reachable; each answers with the error that resolution would have given.
        let Some(group) = store.log_group_mut(region, &input.log_group_name) else {
            return Err(PutLogEventsErrorModeled::ResourceNotFoundException(
                ResourceNotFoundException {
                    message: Some(crate::state::resource_not_found_message("log group")),
                },
            )
            .into());
        };
        let Some(stream) = group.streams.get_mut(&input.log_stream_name) else {
            return Err(PutLogEventsErrorModeled::ResourceNotFoundException(
                ResourceNotFoundException {
                    message: Some(crate::state::resource_not_found_message("log stream")),
                },
            )
            .into());
        };
        // The batch is in chronological order and the stream is kept in
        // `(timestamp, ingestion_seq)` order, so a batch that starts at or after the
        // stream's newest event is simply appended; only a late batch, whose events
        // predate stored ones, needs the merge. The sort is bounded by the stream's
        // storage ceiling, enforced immediately below.
        let appends_in_order = stream
            .events
            .last()
            .zip(batch.first())
            .is_none_or(|(newest, first)| first.key() > newest.key());
        stream.events.extend(batch);
        if !appends_in_order {
            stream.events.sort_by_key(crate::state::StoredEvent::key);
        }
        // Keep the stream inside the emulator's storage ceiling by dropping its oldest
        // events, so repeated writes cannot grow the store without bound.
        stream.enforce_storage_ceiling();
        stream.refresh_event_times();
        // `lastIngestionTime` is "the time of the most recent log event ingested": a call
        // that ingested nothing did not move it.
        if accepted_any {
            stream.last_ingestion_time = Some(ingestion_time);
        }
        stream.upload_sequence_token = Some(next_sequence_token.clone());
        // Nothing accounts for the batch's bytes here: what the group HOLDS is derived from
        // its streams ([`crate::state::LogGroupRecord::held_bytes`]), so storing the events
        // IS the accounting, and the figure `storedBytes` reports is what the group's next
        // metering pass measures rather than anything this ingest writes.

        // The AUDIT half of the group's data protection policies: each detection this batch
        // made is delivered as a finding into the log group the policy's Audit action names,
        // under the same guard the events were stored through, so the findings of an
        // ingestion are in the store by the time the call answers. Written after the source
        // stream is settled, so the borrow of the audited group has ended.
        crate::state::audit_findings::deliver(
            &mut store,
            region,
            &input.log_group_name,
            &findings_destinations,
            &findings,
            ingestion_time,
        );

        // The metric store is written with no log-store guard held, so the two services'
        // stores are never locked at once.
        drop(store);
        // An accepted event whose message is an Embedded Metric Format document publishes
        // the metrics that document declares — "EMF metric creation is enabled for all log
        // groups" unless an account-level metric extraction policy selects this group — so
        // the datapoints are extracted from the events that were actually STORED, stamped
        // with each event's own timestamp. A policy that suppresses this group publishes
        // none of them and counts the skipped documents instead, so a client can see that
        // extraction was disabled rather than broken.
        //
        // A stored event also publishes the metric data the log group's METRIC FILTERS
        // extract from it: a filter whose pattern matches the event publishes its
        // transformation's value, under the dimensions that event resolves, and a filter that
        // does not match publishes its default value where it declares one. This is a rule
        // the log group is configured with rather than a property of the message, so it is
        // independent of the Embedded Metric Format path — one event can feed both, and the
        // per-event ceiling bounds what the two publish BETWEEN them.
        let mut extracted: Vec<crate::state::emf::ExtractedDatapoint> =
            Vec::with_capacity(stored_messages.len());
        for ((timestamp, message), transformed) in stored_messages.iter().zip(&stored_transformed) {
            let declared = if extract_emf_metrics {
                crate::state::emf::extracted_datapoints(message, *timestamp)
            } else {
                crate::state::emf::suppressed_datapoints(message, *timestamp, &input.log_group_name)
            };
            let remaining = crate::state::emf::MAX_DATAPOINTS_PER_EVENT
                .saturating_sub(declared.len());
            extracted.extend(declared);
            extracted.extend(metric_filters.datapoints(
                message,
                transformed.as_deref(),
                *timestamp,
                remaining,
            ));
            // An event that WAS such a document and could not be read as one publishes no
            // metric of its own, so the count of the failure is the only trace it leaves —
            // which is what tells a client its producer is emitting documents the service
            // rejects from one emitting none.
            extracted.extend(crate::state::emf::parsing_error_datapoints(
                message,
                *timestamp,
                &input.log_group_name,
            ));
        }
        // Every ingestion also publishes what the LOG GROUP took in, whatever its events
        // carried: the count of the stored events and their uncompressed bytes, the two
        // `AWS/Logs` metrics of an ingestion.
        extracted.extend(crate::state::emf::ingestion_datapoints(
            &input.log_group_name,
            &stored_messages,
            ingestion_time,
        ));
        crate::state::emf::publish(&*self.engine, &extracted);

        // The same stored events are what the ENABLED Contributor Insights rules collecting
        // from this log group evaluate: "Rules evaluate log events in a CloudWatch Logs log
        // group, enabling you to find contributor data for the log events in that log group."
        // (CloudWatch `PutInsightRule`) — so an event's contribution is attributed as the event
        // ARRIVES, in the one store `GetInsightRuleReport` reports from, rather than by reading
        // this service's streams back at report time.
        ::service_com_amazonaws_cloudwatch_graniteserviceversion20100801::state::insight_rules::
            record_log_events(&*self.engine, &input.log_group_name, &stored_messages);

        Ok((
            PutLogEventsOutput {
                next_sequence_token: Some(next_sequence_token),
                rejected_log_events_info,
                rejected_entity_info,
            },
            deliveries,
        ))
    }
}
