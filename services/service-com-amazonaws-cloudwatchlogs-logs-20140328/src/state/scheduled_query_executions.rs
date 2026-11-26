// SPDX-License-Identifier: CC0-1.0

//! The EXECUTIONS of a scheduled query — the runs its own schedule makes due — as they are
//! recorded, run and reported.
//!
//! `CreateScheduledQuery` creates a query that "runs CloudWatch Logs Insights queries at
//! regular intervals", so a stored query produces runs with nothing else being called:
//! `GetScheduledQueryHistory` "retrieves the execution history of a scheduled query", and
//! every record it reports is one of those runs.
//!
//! WHEN a run happens is therefore owed by the CLOCK rather than by a call, exactly as a
//! started query's status is: the instants a query's own `scheduleExpression` names are walked
//! from the instant the query became eligible to run — the later of when it was created and
//! its `scheduleStartTime` ("The query will not execute before this time") — and each one that
//! has already passed is a run that was owed at that instant even if nobody had looked
//! ([`due_instants`]). A read of the history MATERIALISES those runs; nothing is slept on and
//! no run is ever brought forward because something was read. A query that is `DISABLED` runs
//! nothing, and neither does one past its `scheduleEndTime` ("The query will stop executing
//! after this time").
//!
//! WHAT a run produces is a real Insights query over this account's own log events:
//!
//! * the run mints a query the store then holds ([`super::QueryRecord`]) over the scheduled
//!   query's own string, log groups and lookback window, created AT the instant the run was
//!   triggered — so the `queryId` the history reports is a handle `GetQueryResults` answers
//!   that run's rows from, and the rows are the events of the window rather than of whenever
//!   somebody looked;
//! * the query is then RUN ([`super::insights`]) and its results recorded on it, which is what
//!   fixes the rows that run answers from then on and what the destinations below deliver;
//! * the execution's own status is the status that run reached: `Complete` for a run that
//!   produced its results, and `InvalidQuery` for a query string this service cannot run at
//!   all, carrying the reason as the record's `errorMessage`.
//!
//! WHERE the results go follows the query's `destinationConfiguration`, and a destination is
//! reported as processed only once the delivery really happened — and a delivery happens only
//! where the ROLE that destination names is allowed to make it
//! ([`super::scheduled_query_delivery_authorization`]): each destination's `roleArn` is the
//! role "that grants permissions" for that write, so the write is the role's rather than this
//! service's, and a role IAM does not allow it writes nothing and carries the refusal as that
//! destination's own `errorMessage`:
//!
//! * a lookup-table destination "automatically populate[s] or refresh[es] the specified lookup
//!   table with query results on each scheduled execution", which is a resource of THIS
//!   service: the table is created or replaced in this very store, so a later
//!   `GetLookupTable` reads the rows the run produced;
//! * an Amazon S3 destination is "the Amazon S3 URI where query results are delivered": the
//!   results are written there as an object of the object store, over the in-process callback
//!   the way every other hop of this service to a sibling service is made, so nothing opens a
//!   socket or leaves the host. One settled run writes ONE object, keyed under the URI's own
//!   prefix by the query the results belong to and the run's `queryId`, holding the run's result
//!   rows as the JSON document a consumer of a published result set parses
//!   ([`results_object_key`], [`results_json`]). The REST of that destination's configuration
//!   travels with the write, because each member states a condition of it: `ownerAccountId` is
//!   "the Amazon Web Services accountId for the bucket owning account", so the write states the
//!   owner it expects and the object store is what refuses a bucket another account owns, and
//!   `kmsKeyId` is "the Amazon Resource Name (ARN) of the KMS encryption key", so the object is
//!   written under server-side encryption with that key instead of under the destination
//!   bucket's own default ([`deliver_to_s3`]).
//!
//! WHAT BOUNDS IT: one history read materialises at most [`MAX_CATCHUP_INSTANTS`] schedule
//! instants, keeps at most [`MAX_TRIGGER_HISTORY_RECORDS`] of them per query and carries out at
//! most [`MAX_RUNS_PER_READ`] runs, each spending the same bounded budget every Insights run
//! spends; and each run lands once — a second read of the same execution re-runs nothing.
//!
//! WHICH UNIT the instants are stated in follows each member's own documentation: an epoch
//! instant of this service is stated in MILLISECONDS unless the member itself says it is a
//! number of seconds. A scheduled query's schedule window (`scheduleStartTime`,
//! `scheduleEndTime`) and its history's window say only "in Unix epoch format", stating no
//! unit at all, so each stated bound is read in the magnitude it states and compared in the
//! milliseconds the instants of the RESOURCE (`creationTime`, `lastUpdatedTime`,
//! `lastTriggeredTime`) and every other record of this service are kept in
//! ([`super::scheduled_query_epoch`]), while a history record states its own
//! `triggeredTimestamp` in the seconds a consumer of a run reads it in
//! ([`ScheduledQueryExecution::triggered_secs`]). Only a member that states a number of
//! seconds is seconds by its own words: the lookback OFFSETS (`startTimeOffset`,
//! `endTimeOffset`) and the window of the query a run starts (`StartQuery$startTime`,
//! "specified as epoch time, the number of seconds since January 1, 1970"), which is what
//! [`execution_window_secs`] converts into.

use ::std::sync::Arc;

use ::smithy_server_runtime::EmbeddedEmulator;

use super::callback_client::callback_client;
use super::ComAmazonawsCloudwatchlogsLogs20140328State as State;
use super::ScheduledQueryRecord;
use crate::ops::types::{LookupTableConfiguration, ScheduledQueryDestination, TriggerHistoryRecord};

/// A run that has been triggered and has not produced its results yet, from the model's
/// `ExecutionStatus` enum (`Running` | `InvalidQuery` | `Complete` | `Failed` | `Timeout`).
pub const EXECUTION_STATUS_RUNNING: &str = "Running";

/// A run that produced its results, from the model's `ExecutionStatus` enum.
pub const EXECUTION_STATUS_COMPLETE: &str = "Complete";

/// A run whose query string this service cannot execute over the events it holds, from the
/// model's `ExecutionStatus` enum: the query is invalid rather than the run having failed on
/// the way, which is why the reason is reported as the record's `errorMessage`.
pub const EXECUTION_STATUS_INVALID_QUERY: &str = "InvalidQuery";

/// A destination whose delivery is still owed, from the model's `ActionStatus` enum
/// (`IN_PROGRESS` | `CLIENT_ERROR` | `FAILED` | `COMPLETE`).
pub const DESTINATION_STATUS_IN_PROGRESS: &str = "IN_PROGRESS";

/// A destination the results were delivered to, from the model's `ActionStatus` enum.
pub const DESTINATION_STATUS_COMPLETE: &str = "COMPLETE";

/// A destination the results could not be delivered to, from the model's `ActionStatus` enum.
pub const DESTINATION_STATUS_FAILED: &str = "FAILED";

/// A destination whose delivery was REFUSED — the role it names is not allowed the write — as
/// the service reports such a destination. The recorded refusal of a delivery reports this
/// value, which the model's `ActionStatus` does not declare; the statuses above are the ones
/// it does.
pub const DESTINATION_STATUS_ERROR: &str = "ERROR";

/// An Amazon S3 destination, from the model's `ScheduledQueryDestinationType` enum (`S3` |
/// `LOOKUP_TABLE`).
pub const DESTINATION_TYPE_S3: &str = "S3";

/// A lookup-table destination, from the model's `ScheduledQueryDestinationType` enum.
pub const DESTINATION_TYPE_LOOKUP_TABLE: &str = "LOOKUP_TABLE";

/// How long after a scheduled query becomes eligible to run its FIRST run falls due.
///
/// AWS documents no delay before the first run of a scheduled query — only the schedule that
/// governs the runs after it — so this span is THE EMULATOR'S OWN CHOICE for the transition the
/// clock owes a newly created query. It is deliberately not zero, so a caller that reads the
/// history straight after creating a query still sees the query before its first run; every
/// run after the first falls at the instant the query's OWN `scheduleExpression` names
/// ([`super::Schedule::next_after`]). The instant is derived and never slept on.
pub const FIRST_EXECUTION_DELAY_MS: i64 = 3_000;

/// THE EMULATOR'S OWN CEILING on the execution records one scheduled query keeps, not a
/// retention cited from AWS: a query keeps running for as long as the process does, so the
/// oldest records are dropped once it holds this many rather than growing without bound.
pub const MAX_TRIGGER_HISTORY_RECORDS: usize = 100;

/// The most schedule instants ONE read walks while catching a query up with the clock, so a
/// query whose schedule has named very many instants since it was last read costs a bounded
/// amount of work. What the walk does not reach is caught up by the next read.
const MAX_CATCHUP_INSTANTS: usize = 10_000;

/// The most runs ONE read carries out — the bound on the PRODUCT of how many runs a read can
/// owe and the budget each Insights run spends ([`super::insights::MAX_EXECUTION_TIME`] and its
/// companions), so a query read after a long gap cannot turn one request into unbounded work.
///
/// A run a read does not reach stays owed: its record is already in the history, its own query
/// answers that run's rows when they are asked for ([`super::QueryRecord`]), and the next read
/// settles it.
const MAX_RUNS_PER_READ: usize = 10;

/// Why a destination of a run the store no longer holds the query of was not delivered to: the
/// rows that run produced are no longer there to deliver, because the store dropped its query
/// to stay inside its own ceiling ([`super::MAX_QUERIES`]).
const RESULTS_NO_LONGER_HELD_MESSAGE: &str =
    "the results of this execution are no longer held by the service";

/// One recorded execution of a scheduled query — one `TriggerHistoryRecord`, "a record of a
/// scheduled query execution, including execution status, timestamp, and destination
/// processing results" — as it is stored.
#[derive(Debug, Clone)]
pub struct ScheduledQueryExecution {
    /// `TriggerHistoryRecord$queryId` — "The unique identifier for this query execution",
    /// which is the id the store holds this run's query under, so `GetQueryResults` answers
    /// this run's own rows under it.
    pub query_id: String,
    /// `TriggerHistoryRecord$triggeredTimestamp` — "The timestamp when the scheduled query
    /// execution was triggered". Kept in the epoch MILLISECONDS the store keeps every instant
    /// of a scheduled query in, which is the unit the run's own query is created at, and
    /// REPORTED in the epoch seconds a history record states its instant in
    /// ([`ScheduledQueryExecution::triggered_secs`]).
    pub triggered_ms: i64,
    /// `TriggerHistoryRecord$executionStatus` — "The execution status of the scheduled query
    /// run", one of the [`EXECUTION_STATUS_RUNNING`] family.
    pub status: String,
    /// `TriggerHistoryRecord$errorMessage` — "Error message if the query execution failed",
    /// and nothing at all for a run that did not.
    pub error_message: Option<String>,
    /// `TriggerHistoryRecord$destinations` — "Information about destination processing for
    /// this query execution", one entry per destination the query is configured with.
    pub destinations: Vec<ScheduledQueryDestination>,
    /// Whether this execution's RUN has landed: its results recorded and each destination
    /// processed. A read settles an execution once; one already landed re-runs nothing.
    pub run_landed: bool,
    /// Whether a read has CLAIMED this execution's run. A run is carried out with the store's
    /// guard released, so the read that takes it on claims it inside the same critical section
    /// that found it owed: a second read overlapping the first finds nothing owed here and the
    /// same run cannot be carried out, or delivered, twice.
    pub run_claimed: bool,
}

impl ScheduledQueryExecution {
    /// A run triggered at `triggered_ms`, whose query the store holds under `query_id`, with
    /// the destinations `configuration` names still owed.
    pub fn new(
        query_id: String,
        triggered_ms: i64,
        configuration: Option<&crate::ops::types::DestinationConfiguration>,
    ) -> Self {
        Self {
            query_id,
            triggered_ms,
            // The run's own results have not landed yet, so the execution starts in the
            // status of a run in flight.
            status: EXECUTION_STATUS_RUNNING.to_string(),
            error_message: None,
            destinations: owed_destinations(configuration),
            run_landed: false,
            run_claimed: false,
        }
    }

    /// The instant this run was triggered at as a history record STATES it: the epoch
    /// SECONDS a consumer of a scheduled query's runs reads it in.
    ///
    /// `triggeredTimestamp` says only "The timestamp when the scheduled query execution was
    /// triggered" and the model renders it a plain `long` with no `timestampFormat`, so the
    /// member states no unit of its own; the unit is the seconds this service states the window
    /// of a query's own run in (`StartQuery$startTime`, "the number of seconds since January 1,
    /// 1970"), which is the instant a client lines a reported run up against. The RESOURCE's
    /// own instants (`creationTime`, `lastUpdatedTime`, `lastTriggeredTime`) keep the
    /// milliseconds they are stored in.
    pub fn triggered_secs(&self) -> i64 {
        self.triggered_ms.div_euclid(MILLIS_PER_SECOND)
    }

    /// This execution as the model's `TriggerHistoryRecord`, which is what
    /// `GetScheduledQueryHistory` reports — so one stored execution renders the same way
    /// through any reader of it.
    pub fn reported(&self) -> TriggerHistoryRecord {
        TriggerHistoryRecord {
            query_id: Some(self.query_id.clone()),
            execution_status: Some(self.status.clone()),
            triggered_timestamp: Some(self.triggered_secs()),
            error_message: self.error_message.clone(),
            // A query configured with no destination delivers to none, so the member is
            // reported by nothing rather than as an empty list.
            destinations: (!self.destinations.is_empty()).then(|| self.destinations.clone()),
        }
    }

    /// Record `outcome` on the destination of `destination_type`, which is what makes a
    /// delivery that happened reportable as processed.
    fn settle(&mut self, destination_type: &str, outcome: DeliveryOutcome) {
        for destination in self
            .destinations
            .iter_mut()
            .filter(|destination| destination.destination_type.as_deref() == Some(destination_type))
        {
            destination.status = Some(outcome.status.to_string());
            destination.processed_identifier = outcome.processed_identifier.clone();
            destination.error_message = outcome.error_message.clone();
        }
    }
}

/// The destinations an execution of a query configured with `configuration` owes, each still
/// in progress: a destination is reported as processed only once its delivery has happened.
fn owed_destinations(
    configuration: Option<&crate::ops::types::DestinationConfiguration>,
) -> Vec<ScheduledQueryDestination> {
    let mut owed = Vec::new();
    let Some(configuration) = configuration else {
        return owed;
    };
    if let Some(s3) = &configuration.s3_configuration {
        owed.push(ScheduledQueryDestination {
            destination_type: Some(DESTINATION_TYPE_S3.to_string()),
            // "The identifier for the destination where results are delivered", which for
            // Amazon S3 is the URI the configuration names.
            destination_identifier: Some(s3.destination_identifier.clone()),
            status: Some(DESTINATION_STATUS_IN_PROGRESS.to_string()),
            processed_identifier: None,
            error_message: None,
        });
    }
    if let Some(table) = &configuration.lookup_table_configuration {
        owed.push(ScheduledQueryDestination {
            destination_type: Some(DESTINATION_TYPE_LOOKUP_TABLE.to_string()),
            destination_identifier: Some(table.table_name.clone()),
            status: Some(DESTINATION_STATUS_IN_PROGRESS.to_string()),
            processed_identifier: None,
            error_message: None,
        });
    }
    owed
}

/// What processing one destination produced: the status it reached, the identifier of what it
/// produced there, and why it did not, when it did not.
#[derive(Debug, Clone)]
struct DeliveryOutcome {
    /// One of the [`DESTINATION_STATUS_COMPLETE`] family.
    status: &'static str,
    /// `ScheduledQueryDestination$processedIdentifier` — "The identifier of the processed
    /// result at the destination", for a delivery that produced one.
    processed_identifier: Option<String>,
    /// `ScheduledQueryDestination$errorMessage` — "Error message if destination processing
    /// failed".
    error_message: Option<String>,
}

impl DeliveryOutcome {
    /// A delivery that happened, naming what it produced at the destination.
    fn complete(processed_identifier: Option<String>) -> Self {
        Self {
            status: DESTINATION_STATUS_COMPLETE,
            processed_identifier,
            error_message: None,
        }
    }

    /// A delivery that did not happen, carrying why.
    fn failed(error_message: String) -> Self {
        Self {
            status: DESTINATION_STATUS_FAILED,
            processed_identifier: None,
            error_message: Some(error_message),
        }
    }

    /// A delivery the destination's own role is not allowed to make, carrying the refusal.
    ///
    /// Nothing was written and nothing was produced at the destination, so the entry names no
    /// processed result at all — the member is reported by nothing rather than as a value a
    /// client could read as an object that exists.
    fn denied(error_message: String) -> Self {
        Self {
            status: DESTINATION_STATUS_ERROR,
            processed_identifier: None,
            error_message: Some(error_message),
        }
    }
}

impl ScheduledQueryRecord {
    /// Record `execution` as the newest execution of this query, which also makes it the
    /// query's last triggered run (`lastTriggeredTime`, `lastExecutionStatus` — both report an
    /// execution that happened).
    ///
    /// The history is kept oldest first and bounded by [`MAX_TRIGGER_HISTORY_RECORDS`]: the
    /// oldest record is dropped rather than the store growing without bound.
    pub fn record_execution(&mut self, execution: ScheduledQueryExecution) {
        self.last_triggered_time_ms = Some(execution.triggered_ms);
        self.last_execution_status = Some(execution.status.clone());
        self.trigger_history.push(execution);
        while self.trigger_history.len() > MAX_TRIGGER_HISTORY_RECORDS {
            self.trigger_history.remove(0);
        }
    }

    /// The execution this query holds under `query_id`, to write.
    fn execution_mut(&mut self, query_id: &str) -> Option<&mut ScheduledQueryExecution> {
        self.trigger_history
            .iter_mut()
            .find(|execution| execution.query_id == query_id)
    }
}

/// The instants the clock has ALREADY made due for `record`, oldest first, as of `now_ms`.
///
/// A run is due at an instant the query's own `scheduleExpression` names, from the instant it
/// became eligible to run — the later of its creation and its `scheduleStartTime` — with the
/// first one [`FIRST_EXECUTION_DELAY_MS`] after that instant. A query that is not `ENABLED`
/// runs nothing ("The initial state of the scheduled query"), one whose `scheduleEndTime` has
/// passed stops running after it, and one whose owner records no creation instant at all is a
/// query the SERVICE manages rather than one this store runs
/// ([`super::log_alarm_queries`]), so none of them has an instant due here.
///
/// The two ends of the schedule window are the caller's own "Unix epoch format" instants,
/// which state no unit of their own, so each is read in the magnitude it states and walked in
/// the milliseconds the store keeps its clock in
/// ([`super::scheduled_query_epoch`]).
fn due_instants(record: &ScheduledQueryRecord, now_ms: i64) -> Vec<i64> {
    let Some(created_ms) = record.creation_time_ms else {
        return Vec::new();
    };
    if record.state != super::SCHEDULED_QUERY_STATE_ENABLED {
        return Vec::new();
    }
    let Some(schedule) = super::schedule_of(&record.schedule_expression) else {
        return Vec::new();
    };
    let eligible_from = record
        .schedule_start_time
        .map(super::scheduled_query_epoch::instant_ms)
        .unwrap_or(created_ms)
        .max(created_ms);
    let stops_after = record
        .schedule_end_time
        .map(super::scheduled_query_epoch::window_end_ms);
    let timezone = record.timezone.as_deref();
    let mut candidate = match record.last_triggered_time_ms {
        // Every run after the first falls at the next instant the schedule names after the
        // run before it.
        Some(last) => schedule.next_after(last, timezone),
        None => Some(eligible_from.saturating_add(FIRST_EXECUTION_DELAY_MS)),
    };
    let mut due: ::std::collections::VecDeque<i64> = ::std::collections::VecDeque::new();
    let mut walked = 0usize;
    while let Some(instant) = candidate {
        if instant > now_ms || stops_after.is_some_and(|end| instant > end) {
            break;
        }
        due.push_back(instant);
        // Only the newest records are kept, so a query caught up after a long gap records the
        // runs it ends on rather than every run it ever owed.
        while due.len() > MAX_TRIGGER_HISTORY_RECORDS {
            due.pop_front();
        }
        walked = walked.saturating_add(1);
        if walked >= MAX_CATCHUP_INSTANTS {
            break;
        }
        candidate = schedule.next_after(instant, timezone);
    }
    due.into()
}

/// The window one run triggered at `triggered_ms` reads, in the epoch SECONDS a stored query
/// keeps its range in.
///
/// Both ends are offsets back from the instant the run was triggered: `startTimeOffset` "the
/// time offset in seconds that defines the lookback period for the query [...] how far back in
/// time the query searches from the execution time", and `endTimeOffset` "the time offset in
/// seconds that defines the end of the lookback period". A query that states no end offset
/// ends its window at the execution instant ([`super::DEFAULT_END_TIME_OFFSET_SECONDS`]); one
/// that states no lookback at all reads back over one whole period of its own schedule — the
/// gap between two instants the expression names ([`super::Schedule::interval_after`]) — so
/// consecutive runs of such a query tile the time line rather than reading nothing, and the
/// first run, which falls off the schedule's grid, reads a whole period too.
fn execution_window_secs(
    record: &ScheduledQueryRecord,
    triggered_ms: i64,
    schedule: &super::Schedule,
) -> (i64, i64) {
    let end_offset_secs = record
        .end_time_offset
        .unwrap_or(super::DEFAULT_END_TIME_OFFSET_SECONDS);
    let start_offset_secs = record.start_time_offset.unwrap_or_else(|| {
        schedule
            .interval_after(triggered_ms, record.timezone.as_deref())
            .unwrap_or(0)
            / MILLIS_PER_SECOND
    });
    let end_ms = triggered_ms.saturating_sub(end_offset_secs.saturating_mul(MILLIS_PER_SECOND));
    let start_ms = triggered_ms.saturating_sub(start_offset_secs.saturating_mul(MILLIS_PER_SECOND));
    (start_ms / MILLIS_PER_SECOND, end_ms / MILLIS_PER_SECOND)
}

/// The milliseconds one second holds, the conversion between the epoch milliseconds this
/// service states an instant in and the SECONDS the members that say so are stated in — a
/// query's lookback offsets and the window of the query one run starts.
const MILLIS_PER_SECOND: i64 = 1_000;

impl State {
    /// Materialise the executions the clock has ALREADY made due for the scheduled query
    /// `identifier` names, as of `now_ms`, answering the `queryId` of every recorded execution
    /// whose run has not landed yet — oldest first.
    ///
    /// Each materialised run mints the query it ran ([`super::QueryRecord`]) over the scheduled
    /// query's own string, log groups and lookback window, created AT the instant the run was
    /// triggered: that query has already run, so the `queryId` the history reports is the
    /// handle `GetQueryResults` answers that run's rows from.
    pub fn materialize_due_scheduled_query_executions(
        &mut self,
        identifier: &str,
        now_ms: i64,
    ) -> Vec<String> {
        let Some(record) = self.scheduled_query(identifier).cloned() else {
            return Vec::new();
        };
        let Some(schedule) = super::schedule_of(&record.schedule_expression) else {
            return Vec::new();
        };
        for triggered_ms in due_instants(&record, now_ms) {
            let query_id = super::mint_query_id(self.take_query_seq());
            let (start_secs, end_secs) = execution_window_secs(&record, triggered_ms, &schedule);
            let (run_names, run_identifiers) = run_log_groups(&record);
            let mut query = super::QueryRecord::new(
                &query_id,
                &scheduled_query_region(&record),
                &record.query_language,
                &record.query_string,
                run_names,
                start_secs,
                end_secs,
                triggered_ms,
            );
            // The configuration named those log groups by name or by ARN, and a query reports
            // the groups it processed under the identifier it was given
            // ([`super::QueryRecord::log_group_identifiers`]).
            query.log_group_identifiers = run_identifiers;
            // The run happened AT the instant the schedule made it due, so the query it minted
            // is not one waiting on the clock to run: it is one that has run, whose results
            // this same call records on it ([`settle`]).
            query.status = super::QUERY_STATUS_COMPLETE.to_string();
            query.running_due_ms = None;
            query.complete_due_ms = None;
            // Its execution ended at that same instant, which is the span its reported
            // duration is measured over ([`super::QueryRecord::query_duration_ms`]).
            query.ended_time_ms = Some(triggered_ms);
            // "The ARN of the user who ran the query": an automated execution is run by the
            // scheduled query's own role ("The ARN of the IAM role used to execute the query
            // and deliver results"), not by whoever read the history that materialised it.
            query.user_identity = Some(record.execution_role_arn.clone());
            // The configuration names the log groups and the lookback window outside the query
            // string, so the query this run stores is the effective one those name
            // ([`super::QueryRecord::set_effective_query_string`]).
            query.set_effective_query_string(
                super::query_admission::pipeline_selects_its_own_sources(&record.query_string),
            );
            self.queries.insert(query_id.clone(), query);
            self.enforce_query_ceiling();
            let mut execution = ScheduledQueryExecution::new(
                query_id,
                triggered_ms,
                record.destination_configuration.as_ref(),
            );
            // The run has produced its results; a query string this service cannot run at all
            // is what turns that into `InvalidQuery` once the run lands ([`record_run`]).
            execution.status = EXECUTION_STATUS_COMPLETE.to_string();
            if let Some(held) = self.scheduled_query_mut(identifier) {
                held.record_execution(execution);
            }
        }
        // The runs this read TAKES ON, claimed in the same critical section that found them
        // owed: the run itself happens with the guard released, so a read overlapping this one
        // must not carry out the same run a second time. At most
        // [`MAX_RUNS_PER_READ`] of them; the rest stay owed for the next read.
        let mut owed: Vec<String> = Vec::new();
        if let Some(held) = self.scheduled_query_mut(identifier) {
            for execution in held
                .trigger_history
                .iter_mut()
                .filter(|execution| !execution.run_landed && !execution.run_claimed)
                .take(MAX_RUNS_PER_READ)
            {
                execution.run_claimed = true;
                owed.push(execution.query_id.clone());
            }
        }
        owed
    }
}

/// The log groups one run of `record` reads, resolved to the names the store keys log groups
/// by: "An array of log group names or ARNs to query", so either form names the same group —
/// and, beside each, the identifier the configuration named that group by, which is the form a
/// query reports its processed log groups under
/// ([`super::QueryRecord::log_group_identifiers`]). A
/// query that names none leaves them to its own query string, exactly as a started query whose
/// `SOURCE` command selects them does.
/// The Region one run of `record` reads its log groups in: the Region the scheduled query was
/// created in, which its own ARN carries ([`super::scheduled_query_arn`]) — a log group
/// belongs to the Region it was created in, so a query never reads another Region's groups.
fn scheduled_query_region(record: &ScheduledQueryRecord) -> String {
    super::arn_region(&record.arn)
        .unwrap_or(super::DEFAULT_REGION)
        .to_string()
}

fn run_log_groups(record: &ScheduledQueryRecord) -> (Vec<String>, Vec<String>) {
    let mut names: Vec<String> = Vec::with_capacity(record.log_group_identifiers.len());
    let mut named_by: Vec<String> = Vec::with_capacity(record.log_group_identifiers.len());
    for identifier in &record.log_group_identifiers {
        let name = super::log_group_name_from_identifier(identifier).to_string();
        if !names.contains(&name) {
            names.push(name);
            named_by.push(identifier.clone());
        }
    }
    (names, named_by)
}

/// Materialise, run and deliver every execution the clock owes the scheduled query
/// `identifier` names.
///
/// This is what makes a read of the history report runs that really happened: the runs the
/// clock already owed are recorded, each one's query is RUN over the events of its own window
/// and its results recorded on it, and each destination the query is configured with is
/// delivered to before it is reported as processed.
///
/// The store's guard is never held across a run or a delivery: everything a run needs is read
/// under it ([`super::insights::prepare`]), the run and the Amazon S3 write then happen with it
/// released, and it is taken again only to record what each produced.
pub async fn settle<Eng: Send + Sync + 'static>(
    engine: &Arc<Eng>,
    callback: &EmbeddedEmulator,
    region: &str,
    identifier: &str,
) {
    // The query's record lives in this very store, so a store that is not there holds no
    // query whose runs are owed.
    let Some(state) = super::service_state(&**engine) else {
        return;
    };
    let owed = state
        .lock()
        .materialize_due_scheduled_query_executions(identifier, super::now_ms());

    for query_id in owed {
        // Everything the run needs is read under the guard, which is then released: the query
        // below runs with no lock held.
        let prepared = {
            let store = state.lock();
            store
                .queries
                .get(&query_id)
                .map(|query| super::insights::prepare(&store, query))
        };
        // A query the store no longer holds was dropped by its ceiling, so there is no run left
        // to do over it: the execution lands as a run whose results are gone, carrying that as
        // its reason, rather than staying owed for every later read to retry.
        let Some(prepared) = prepared else {
            let mut store = state.lock();
            if let Some(execution) = store
                .scheduled_query_mut(identifier)
                .and_then(|record| record.execution_mut(&query_id))
            {
                execution.settle(
                    DESTINATION_TYPE_S3,
                    DeliveryOutcome::failed(RESULTS_NO_LONGER_HELD_MESSAGE.to_string()),
                );
                execution.settle(
                    DESTINATION_TYPE_LOOKUP_TABLE,
                    DeliveryOutcome::failed(RESULTS_NO_LONGER_HELD_MESSAGE.to_string()),
                );
                execution.run_landed = true;
            }
            continue;
        };
        let execution = super::insights::run(prepared).await;
        // Each destination is handed the rows in the encoding IT takes: a lookup table holds the
        // CSV body its own operations read ([`super::parse_table_body`]), and an Amazon S3
        // destination the JSON document a consumer of a published result set parses.
        let table_body = results_csv(&execution);
        let object_body = results_json(&execution);

        // The lookup table a run refreshes is written under the role that destination's own
        // configuration names, so whether that write may happen at all is decided BEFORE the
        // store's guard is taken: the decision is IAM's, over the in-process hop, and the
        // refresh itself then happens under the guard
        // ([`super::scheduled_query_delivery_authorization`]).
        let lookup_target = {
            let store = state.lock();
            lookup_table_delivery(&store, identifier, region)
        };
        let lookup_refusal = match (&execution.failed, &lookup_target) {
            (None, Some(target)) => {
                super::scheduled_query_delivery_authorization::withheld(
                    callback,
                    region,
                    &target.role_arn,
                    target.action(),
                    &target.table_arn,
                )
                .await
            }
            // A run that could not run at all delivered nothing, so there is no write to
            // authorize; a query configured with no lookup table has no such delivery either.
            _ => None,
        };

        let deliveries = {
            let mut store = state.lock();
            // "Returns the results FROM the specified query": what this run produced is
            // recorded on its own query, so `GetQueryResults` reports this run's rows however
            // the log groups it read change afterwards.
            if let Some(query) = store.queries.get_mut(&query_id) {
                query.record_snapshot(execution.clone());
            }
            record_run(
                &mut store,
                identifier,
                &query_id,
                region,
                RunProduct {
                    failed: execution.failed.as_deref(),
                    table_body: table_body.as_deref(),
                    object_body: &object_body,
                    lookup_refusal,
                },
            )
        };

        // An Amazon S3 destination belongs to the object store rather than to this service,
        // so the write happens with this store's guard released.
        for delivery in deliveries {
            // The object is written under the role the destination names, so the write happens
            // only where the permissions in force on that role allow it: a delivery the role is
            // not allowed to make writes NOTHING and carries the refusal instead of naming an
            // object that would never have been there.
            let refusal = super::scheduled_query_delivery_authorization::withheld(
                callback,
                region,
                &delivery.role_arn,
                super::scheduled_query_delivery_authorization::S3_DELIVERY_ACTION,
                &super::scheduled_query_delivery_authorization::object_arn(
                    &delivery.role_arn,
                    &delivery.bucket,
                    &delivery.key,
                ),
            )
            .await;
            let outcome = match refusal {
                Some(refusal) => DeliveryOutcome::denied(refusal),
                None => deliver_to_s3(callback, region, &delivery).await,
            };
            let mut store = state.lock();
            if let Some(execution) = store
                .scheduled_query_mut(identifier)
                .and_then(|record| record.execution_mut(&query_id))
            {
                execution.settle(DESTINATION_TYPE_S3, outcome);
            }
        }

        // The run has landed: its results are recorded and every destination has been
        // processed, so a later read reports it rather than running it again.
        if let Some(execution) = state
            .lock()
            .scheduled_query_mut(identifier)
            .and_then(|record| record.execution_mut(&query_id))
        {
            execution.run_landed = true;
        }
    }
}

/// Record what one run produced on the execution the history reports, deliver to the
/// destination this service OWNS — the lookup table — and answer the Amazon S3 deliveries the
/// execution still owes.
///
/// What the run produced, and what is already known about its deliveries, is [`RunProduct`].
fn record_run(
    store: &mut State,
    identifier: &str,
    query_id: &str,
    region: &str,
    product: RunProduct<'_>,
) -> Vec<S3Delivery> {
    let RunProduct {
        failed,
        table_body,
        object_body,
        lookup_refusal,
    } = product;
    let Some(configuration) = store
        .scheduled_query(identifier)
        .map(|record| record.destination_configuration.clone())
    else {
        return Vec::new();
    };

    // A query this service cannot run produced nothing to deliver, so every destination it is
    // configured with reports that same reason rather than a delivery that did not happen; a
    // table the destination's role may not write is not written either, and carries the
    // refusal.
    let lookup_outcome = configuration
        .as_ref()
        .and_then(|configuration| configuration.lookup_table_configuration.as_ref())
        .map(|table| match (failed, lookup_refusal) {
            (Some(reason), _) => DeliveryOutcome::failed(reason.to_string()),
            (None, Some(refusal)) => DeliveryOutcome::denied(refusal),
            (None, None) => refresh_lookup_table(store, table, table_body, region),
        });

    if let Some(execution) = store
        .scheduled_query_mut(identifier)
        .and_then(|record| record.execution_mut(query_id))
    {
        execution.status = match failed {
            Some(_) => EXECUTION_STATUS_INVALID_QUERY.to_string(),
            None => EXECUTION_STATUS_COMPLETE.to_string(),
        };
        execution.error_message = failed.map(str::to_string);
        if let Some(outcome) = lookup_outcome {
            execution.settle(DESTINATION_TYPE_LOOKUP_TABLE, outcome);
        }
    }
    // The query's own last execution status is the status of its newest run.
    if let Some(record) = store.scheduled_query_mut(identifier) {
        let newest = record
            .trigger_history
            .last()
            .map(|execution| execution.status.clone());
        if let Some(status) = newest {
            record.last_execution_status = Some(status);
        }
    }

    let Some(s3) = configuration
        .as_ref()
        .and_then(|configuration| configuration.s3_configuration.as_ref())
    else {
        return Vec::new();
    };
    // What this run OWES the object store: the one object holding the result set it produced —
    // a run that could not run at all delivered nothing and says why instead.
    let owed = match failed {
        Some(reason) => Err(DeliveryOutcome::failed(reason.to_string())),
        None => match s3_uri_parts(&s3.destination_identifier) {
            Some((bucket, prefix)) => {
                let name = store
                    .scheduled_query(identifier)
                    .map(|record| record.name.clone())
                    .unwrap_or_default();
                Ok(S3Delivery {
                    uri: s3.destination_identifier.clone(),
                    bucket,
                    key: results_object_key(&prefix, &name, query_id),
                    body: object_body.to_string(),
                    // The role "that grants permissions to write query results to the
                    // specified Amazon S3 destination": the write is made under it, so it
                    // travels with the delivery it authorizes.
                    role_arn: s3.role_arn.clone(),
                    // The two conditions the destination's own configuration puts on that
                    // write, each stated by the write itself. A member the configuration
                    // leaves empty states nothing: `ownerAccountId` and `kmsKeyId` are both
                    // optional, so a destination naming neither is delivered to with no owner
                    // expected and under the bucket's own default encryption.
                    owner_account_id: stated(s3.owner_account_id.as_deref()),
                    kms_key_id: stated(s3.kms_key_id.as_deref()),
                })
            }
            // A destination that is no Amazon S3 URI addresses no bucket, so there is nowhere
            // to deliver to rather than a delivery that failed on the way.
            None => Err(DeliveryOutcome::failed(format!(
                "{} is not an Amazon S3 URI results can be delivered to",
                s3.destination_identifier
            ))),
        },
    };
    match owed {
        Ok(delivery) => vec![delivery],
        Err(outcome) => {
            if let Some(execution) = store
                .scheduled_query_mut(identifier)
                .and_then(|record| record.execution_mut(query_id))
            {
                execution.settle(DESTINATION_TYPE_S3, outcome);
            }
            Vec::new()
        }
    }
}

/// What one run produced, as [`record_run`] is handed it.
struct RunProduct<'a> {
    /// Why the run could not run at all, for a query string this service cannot execute.
    failed: Option<&'a str>,
    /// The rows it produced as the CSV a lookup table holds.
    table_body: Option<&'a str>,
    /// The same rows as the JSON document an Amazon S3 destination is handed.
    object_body: &'a str,
    /// Why the lookup-table destination's own role may not make that write
    /// ([`super::scheduled_query_delivery_authorization`]), decided before the store's guard
    /// was taken: such a delivery does not happen at all.
    lookup_refusal: Option<String>,
}

/// One object a run writes to its Amazon S3 destination.
#[derive(Debug)]
struct S3Delivery {
    /// The destination URI as the query's configuration names it, which the object's own URI
    /// is built from.
    uri: String,
    /// The bucket that URI names.
    bucket: String,
    /// The key the results are written under.
    key: String,
    /// The results, as the JSON document the destination is handed.
    body: String,
    /// The role the write is made under, whose permissions decide whether it happens at all
    /// ([`super::scheduled_query_delivery_authorization`]).
    role_arn: String,
    /// `S3Configuration$ownerAccountId` — "The Amazon Web Services accountId for the bucket
    /// owning account" — which the write states as the owner it expects, so a bucket another
    /// account owns is refused by the object store rather than written to.
    owner_account_id: Option<String>,
    /// `S3Configuration$kmsKeyId` — "The Amazon Resource Name (ARN) of the KMS encryption key"
    /// — which the write states as the key the delivered object is encrypted under. A
    /// destination naming none leaves the object to the destination bucket's own default
    /// encryption configuration.
    kms_key_id: Option<String>,
}

/// The value a member STATES, which is nothing at all for one left empty: `ownerAccountId` and
/// `kmsKeyId` are both optional members of `S3Configuration`, and `kmsKeyId` admits the empty
/// string (@length min 0), so a blank value names no owner and no key rather than one the write
/// could state.
fn stated(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// The lookup-table write one run owes, as the decision about it is taken with no store guard
/// held.
#[derive(Debug)]
struct LookupTableDelivery {
    /// The role the table is created or updated under (`LookupTableConfiguration$roleArn`).
    role_arn: String,
    /// The table the rows are written to, which is the resource that write is authorized
    /// against.
    table_arn: String,
    /// Whether this account already holds that table, which is what decides WHICH of the two
    /// calls the refresh makes.
    held: bool,
}

impl LookupTableDelivery {
    /// The IAM action this delivery performs: the role's permissions are the ones to "create
    /// or update the lookup table with query results", and which of the two the refresh makes
    /// follows whether the table is there to update.
    fn action(&self) -> &'static str {
        if self.held {
            super::scheduled_query_delivery_authorization::LOOKUP_TABLE_UPDATE_ACTION
        } else {
            super::scheduled_query_delivery_authorization::LOOKUP_TABLE_CREATE_ACTION
        }
    }
}

/// The lookup-table write the scheduled query `identifier` names owes, or `None` when it is
/// configured with no such destination.
///
/// Read under the store's guard and answered as owned values, so the authorization decision it
/// feeds is taken with that guard released.
fn lookup_table_delivery(
    store: &State,
    identifier: &str,
    region: &str,
) -> Option<LookupTableDelivery> {
    let table = store
        .scheduled_query(identifier)?
        .destination_configuration
        .as_ref()?
        .lookup_table_configuration
        .clone()?;
    let held = store.lookup_tables.contains_key(&table.table_name);
    Some(LookupTableDelivery {
        role_arn: table.role_arn,
        table_arn: super::lookup_table_arn(region, &table.table_name),
        held,
    })
}

/// The bucket and the key prefix an `s3://bucket/prefix` URI names, or `None` for a value that
/// is not such a URI.
fn s3_uri_parts(uri: &str) -> Option<(String, String)> {
    let rest = uri.strip_prefix("s3://")?;
    let (bucket, prefix) = match rest.split_once('/') {
        Some((bucket, prefix)) => (bucket, prefix),
        None => (rest, ""),
    };
    (!bucket.is_empty()).then(|| (bucket.to_string(), prefix.to_string()))
}

/// The key one run's results are written under: the prefix the destination URI names, then the
/// scheduled query the results belong to and the id of the run that produced them, with the
/// suffix of the JSON document the object holds — so one prefix holds the results of several
/// queries and of several runs without collision, and a consumer that knows the run's `queryId`
/// knows the key without listing anything.
fn results_object_key(prefix: &str, name: &str, query_id: &str) -> String {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        format!("{name}/{query_id}.json")
    } else {
        format!("{prefix}/{name}/{query_id}.json")
    }
}

/// Write one run's results to the Amazon S3 destination it is configured with, answering what
/// the delivery produced.
///
/// Amazon S3 is reached the way the framework documents a handler reaching another emulated
/// service: an AWS SDK client over the in-process callback's HTTP client and credentials, so
/// nothing here opens a socket or leaves the host.
async fn deliver_to_s3(
    callback: &EmbeddedEmulator,
    region: &str,
    delivery: &S3Delivery,
) -> DeliveryOutcome {
    let region = ::service_common::arn::region_label(region).unwrap_or(super::DEFAULT_REGION);
    // The emulator serves one endpoint for every service, so the bucket travels in the path
    // rather than in a per-bucket host the router could not resolve.
    let client = callback_client!(aws_sdk_s3, callback, "s3", region, force_path_style(true));
    let answer = client
        .put_object()
        .bucket(&delivery.bucket)
        .key(&delivery.key)
        .body(::aws_sdk_s3::primitives::ByteStream::from(
            delivery.body.clone().into_bytes(),
        ))
        // "The Amazon Web Services accountId for the bucket owning account": the destination
        // names the account the bucket is expected to belong to, so the write states it and
        // Amazon S3 is what judges it — a bucket owned by anyone else takes nothing.
        .set_expected_bucket_owner(delivery.owner_account_id.clone())
        // "The Amazon Resource Name (ARN) of the KMS encryption key": a destination that names
        // one has its object encrypted under that key, which is server-side encryption with a
        // KMS key and so names that algorithm beside it ("This parameter is allowed if and only
        // if SSEAlgorithm is set to aws:kms or aws:kms:dsse",
        // `ApplyServerSideEncryptionByDefault$KMSMasterKeyID`). A destination that names no key
        // states neither, which leaves the object to the bucket's own default configuration.
        .set_server_side_encryption(
            delivery
                .kms_key_id
                .as_ref()
                .map(|_| ::aws_sdk_s3::types::ServerSideEncryption::AwsKms),
        )
        .set_ssekms_key_id(delivery.kms_key_id.clone())
        .send()
        .await;
    match answer {
        // "The identifier of the processed result at the destination": the object the results
        // were written to, named as the URI that addresses it.
        Ok(_) => DeliveryOutcome::complete(Some(format!(
            "s3://{}/{}",
            delivery.bucket, delivery.key
        ))),
        Err(error) => {
            let reported = ::aws_smithy_types::error::display::DisplayErrorContext(&error);
            // The caller's own values are rendered in their escaped `Debug` form, so a bucket
            // name or prefix carrying a newline cannot forge a log line.
            ::tracing::warn!(
                destination = ?delivery.uri,
                key = ?delivery.key,
                error = %reported,
                "a scheduled query's results could not be written to Amazon S3"
            );
            DeliveryOutcome::failed(format!("{reported}"))
        }
    }
}

/// Create or replace the lookup table one run delivers its results to, answering what the
/// delivery produced.
///
/// "The query results automatically populate or refresh the specified lookup table on each
/// scheduled execution": the table is a resource of THIS service, so the delivery writes it
/// into this very store and a later `GetLookupTable` reads the rows the run produced. A table
/// the delivery creates carries the description, key and tags its configuration names — "the
/// service applies tags only during initial table creation" — and a refresh replaces the
/// content alone.
fn refresh_lookup_table(
    store: &mut State,
    configuration: &LookupTableConfiguration,
    results: Option<&str>,
    region: &str,
) -> DeliveryOutcome {
    // A run that produced no rows has nothing to populate the table with, so the table it
    // holds is left as it is.
    let Some(body) = results else {
        return DeliveryOutcome::complete(None);
    };
    let shape = match super::parse_table_body(body) {
        Ok(shape) => shape,
        Err(rejection) => {
            return DeliveryOutcome::failed(match rejection {
                super::TableBodyRejection::Unreadable(message) => message,
                super::TableBodyRejection::DuplicateFields => {
                    super::DUPLICATE_TABLE_FIELDS_MESSAGE.to_string()
                }
            })
        }
    };
    let now = super::now_ms();
    let arn = super::lookup_table_arn(region, &configuration.table_name);
    // The store's own ceilings bound the tables one account holds and the bytes they hold
    // together ([`super::MAX_LOOKUP_TABLES`], [`super::MAX_LOOKUP_TABLE_BYTES_TOTAL`]), so a
    // delivery that would grow it past either does not happen rather than growing the store on
    // the clock. A refresh REPLACES the table's content, so what it would add is the new body
    // less the body it replaces.
    let held_bytes = store
        .lookup_tables
        .get(&configuration.table_name)
        .map(|held| held.table_body.len())
        .unwrap_or_default();
    let prospective_bytes = store
        .lookup_table_bytes()
        .saturating_sub(held_bytes)
        .saturating_add(body.len());
    if prospective_bytes > super::MAX_LOOKUP_TABLE_BYTES_TOTAL {
        return DeliveryOutcome::failed(format!(
            "the lookup tables of this account may hold at most {} bytes in total",
            super::MAX_LOOKUP_TABLE_BYTES_TOTAL
        ));
    }
    if let Some(held) = store.lookup_tables.get_mut(&configuration.table_name) {
        held.replace_content(body.to_string(), shape, now);
        return DeliveryOutcome::complete(Some(held.arn.clone()));
    }
    if store.lookup_tables.len() >= super::MAX_LOOKUP_TABLES {
        return DeliveryOutcome::failed(format!(
            "the maximum of {} lookup tables per account has been reached",
            super::MAX_LOOKUP_TABLES
        ));
    }
    let mut table = super::LookupTableRecord::new(
        &configuration.table_name,
        &arn,
        body.to_string(),
        shape,
        now,
    );
    table.description = configuration.description.clone();
    table.kms_key_id = configuration.kms_key_id.clone();
    table.tags = configuration
        .tags
        .iter()
        .flatten()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    store
        .lookup_tables
        .insert(configuration.table_name.clone(), table);
    DeliveryOutcome::complete(Some(arn))
}

/// The fields of one result row a DESTINATION is handed: the ones the query PROJECTED.
///
/// `@ptr` is not among them: "the fields you specify in your query are returned, along with a
/// @ptr field, which is the identifier for the log record. You can use the value of @ptr in a
/// GetLogRecord operation to get the full log record" (`GetQueryResults`) — that pointer is the
/// handle the interactive read hands a caller for fetching the whole record, not a field of the
/// result set a delivery carries.
fn delivered_fields(row: &[(String, String)]) -> impl Iterator<Item = &(String, String)> {
    row.iter()
        .filter(|(field, _)| field != super::insights::FIELD_PTR)
}

/// One run's results as the JSON document the run's Amazon S3 destination is handed: an array
/// holding one object per result row, each carrying exactly the fields that row projected, in
/// the order the query ordered the rows.
///
/// A run that produced no rows delivers the empty array: the run settled, and the object it owes
/// its destination holds the result set it produced, which holds nothing.
fn results_json(execution: &super::insights::Execution) -> String {
    let rows: Vec<::serde_json::Value> = execution
        .rows
        .iter()
        .map(|row| {
            ::serde_json::Value::Object(
                delivered_fields(row)
                    .map(|(field, value)| {
                        (field.clone(), ::serde_json::Value::String(value.clone()))
                    })
                    .collect(),
            )
        })
        .collect();
    ::serde_json::Value::Array(rows).to_string()
}

/// One run's results as the CSV a lookup-table destination holds: a header row naming the fields
/// the first row carries, then one row per result in the order the query ordered them.
///
/// `None` for a run that produced no rows: there is no header row to name, so there is nothing
/// to deliver.
fn results_csv(execution: &super::insights::Execution) -> Option<String> {
    let fields: Vec<String> = delivered_fields(execution.rows.first()?)
        .map(|(field, _)| field.clone())
        .collect();
    let mut writer = ::csv::Writer::from_writer(Vec::new());
    // Writing to a `Vec` cannot fail, and neither can finishing the records over one.
    writer.write_record(&fields).ok()?;
    for row in &execution.rows {
        let values: Vec<&str> = fields
            .iter()
            .map(|field| {
                row.iter()
                    .find(|(name, _)| name == field)
                    .map(|(_, value)| value.as_str())
                    .unwrap_or_default()
            })
            .collect();
        writer.write_record(&values).ok()?;
    }
    let body = writer.into_inner().ok()?;
    String::from_utf8(body).ok()
}
