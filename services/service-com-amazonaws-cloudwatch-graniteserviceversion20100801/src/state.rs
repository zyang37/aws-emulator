// SPDX-License-Identifier: CC0-1.0

//! Engine state for the com-amazonaws-cloudwatch-graniteserviceversion20100801 service.
//!
//! Three stores plus the helpers the metric, alarm and metric-stream handlers share:
//!
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::metrics`] — the ingested
//!   time series, keyed by (namespace, metric name, normalised dimension set), exactly as
//!   `PutMetricData` creates them and `ListMetrics` / `GetMetricStatistics` read them back.
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::alarms`] and
//!   [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::alarm_history`] — the
//!   metric-alarm lifecycle written by `PutMetricAlarm` / `SetAlarmState` / `DeleteAlarms`
//!   and read by `DescribeAlarms` and `DescribeAlarmHistory`.
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::composite_alarms`] — the
//!   composite alarms written by `PutCompositeAlarm`, whose state is EVALUATED from their
//!   `AlarmRule` over the alarms the rule references
//!   ([`ComAmazonawsCloudwatchGraniteserviceversion20100801State::evaluate_composite_alarms`]).
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::log_alarms`] — the log
//!   alarms written by `PutLogAlarm` and read back by `DescribeAlarms`, each carrying the
//!   configuration of the CloudWatch Logs scheduled query it evaluates, the runs of that query
//!   and the aggregated values they produced, which is what its state is EVALUATED from
//!   ([`log_alarm_evaluation`]).
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::metric_streams`] — the
//!   metric streams written by `PutMetricStream` and read back by `GetMetricStream`.
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::insight_rules`] — the
//!   Contributor Insights rules written by `PutInsightRule`, read back by
//!   `DescribeInsightRules` and removed by `DeleteInsightRules`, each holding what the log
//!   events it has evaluated contributed ([`insight_rules`]), which is what
//!   `GetInsightRuleReport` reports from.
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::anomaly_detectors`] — the
//!   anomaly detection models written by `PutAnomalyDetector`, read back by
//!   `DescribeAnomalyDetectors` and removed by `DeleteAnomalyDetector`, each reported
//!   `PENDING_TRAINING` until the training its write started comes due
//!   ([`ComAmazonawsCloudwatchGraniteserviceversion20100801State::settle_anomaly_detector_training`]).
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::dashboards`] — the
//!   dashboards written by `PutDashboard` and read back by `GetDashboard` and
//!   `ListDashboards`, each holding the `DashboardBody` document verbatim.
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::otel_enrichment`] — the
//!   account's vended-metric enrichment configuration, written by `StartOTelEnrichment`,
//!   `UpdateOTelEnrichment` and `StopOTelEnrichment` and read back by `GetOTelEnrichment`.
//! * [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::dataset_kms_keys`] — the
//!   customer managed KMS key each Region's default dataset is encrypted with, read back by
//!   `GetDataset` and removed by `DisassociateDatasetKmsKey`.
//!
//! An alarm is stored as the modelled [`MetricAlarm`] shape itself rather than a parallel
//! record, so every member `PutMetricAlarm` accepts round-trips through `DescribeAlarms`
//! without a field-by-field copy that can silently drop one. A metric stream is stored the
//! same way, as the modelled [`GetMetricStreamOutput`] its reader returns.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use ::serde_json::{Map, Value};

use crate::ops::types::{
    ActionConfiguration, AlarmHistoryItem, AnomalyDetector, CompositeAlarm, Dimension,
    EvaluationCriteria, EvaluationWindow, GetMetricStreamOutput, LogAlarm, MetricAlarm,
    MetricDataQuery, MetricMathAnomalyDetector, OTelEnrichmentMetricSelector,
    ResourceMetricsConfiguration, ResourceNotFoundException, ScheduledQueryConfiguration,
    SingleMetricAnomalyDetector, Tag, WarmUpConfiguration,
};

/// The action notifications an alarm state transition owes, and how they are delivered to
/// the ARNs the alarm names.
pub mod alarm_actions;

/// The action lists an alarm writer's request carries, and the refusal of an action ARN whose
/// vendor publishes the form of its relative id — re-exported beside this module's own
/// [`foreign_action_region_error`], the other rule every alarm writer judges those same lists
/// by, so the pair reads alike wherever it is applied.
pub use alarm_actions::{unknown_action_relative_id_error, ConfiguredActions};

/// The event a change to an ALARM's CONFIGURATION publishes onto the account's default event
/// bus, and the writes that publish none.
pub mod alarm_configuration_events;

/// The alarm mute rules this store holds, and the mute windows their schedules name.
/// Re-exported below, so a handler reaches them as `crate::state::…` like every other part of
/// this store.
pub mod alarm_mute_rules;

pub use alarm_mute_rules::*;

/// A metric alarm's `StateValue`, computed from the datapoints this store holds.
pub mod alarm_evaluation;

/// A LOG alarm's `StateValue`, computed from the results the scheduled query this service manages
/// for it produces, and the executions of that query. Re-exported below, so a handler reaches
/// them as `crate::state::…` like every other part of this store.
pub mod log_alarm_evaluation;

pub use log_alarm_evaluation::{LogQueryExecution, LogQueryResult};

/// What a READ of a metric alarm reports: the identity of the write that created it, and the
/// metric identity it was configured with. Re-exported below, so a handler reaches them as
/// `crate::state::…` like every other part of this store.
pub mod alarm_reads;

pub use alarm_reads::*;

/// The anomaly detection models this store holds: the identifier a write mints for one, the
/// record it stores, and what a read of that record reports. Re-exported below, so a handler
/// reaches them as `crate::state::…` like every other part of this store.
pub mod anomaly_detector_reads;

pub use anomaly_detector_reads::*;

/// The Contributor Insights rule syntax a `RuleDefinition` carries, evaluated over the log
/// events ingested into the log groups a rule names, and the report `GetInsightRuleReport`
/// answers from what that evaluation collected.
pub mod insight_rules;

/// The Contributor Insights rule RECORDS this store holds, and the managed-rule catalog a
/// managed rule is enabled from. Re-exported below, so a handler reaches them as
/// `crate::state::…` like every other part of this store.
pub mod insight_rule_records;

pub use insight_rule_records::*;

/// The Contributor Insights rules another service mints for one of its own resources, and the
/// contributions that resource's data plane attributes to them. Re-exported below, so a handler
/// and a service crate reach them as `crate::state::…` like every other part of this store.
pub mod resource_insight_rules;

pub use resource_insight_rules::*;

/// The metric math expression language a `MetricDataQuery$Expression` carries, parsed and
/// evaluated over the series this store holds.
pub mod metric_math;

/// The CloudWatch Metrics Insights query a `MetricDataQuery$Expression` may carry instead,
/// evaluated over the series this store holds.
pub mod metrics_insights;

/// A `MetricDataQuery` array — what `GetMetricData` answers from and what a metric-math
/// alarm's configuration is — resolved over the series this store holds.
pub mod metric_query;

/// The metric widget definition `GetMetricWidgetImage` renders, resolved over the series this
/// store holds and drawn into the graph it answers with.
pub mod metric_widget;

/// The records a running metric stream exports into its Amazon Data Firehose destination for
/// the metric updates this store takes.
pub mod metric_stream_export;

/// Whether the customer managed key a dataset association names can be used by this service at
/// all: the preconditions AWS KMS's own account of that key decides.
pub mod dataset_kms_key;

/// The one in-process KMS client this service asks another service's facts about a key through.
pub(crate) mod kms_in_process;

/// How the metric-stream switches refuse a `Names` entry outside the constraints the list's
/// element shape declares.
pub mod metric_stream_names;

/// Whether a composite alarm's actions are SUPPRESSED, and by which of the modelled reasons.
pub mod composite_suppression;

/// The usage telemetry this service publishes about its own API: the `CallCount` series every
/// served call is counted into.
pub mod usage;
mod statistics;
pub use statistics::*;

/// The `AlarmRule` expression language a composite alarm's rule carries, and the parse that
/// reads it. Re-exported below, so a handler reaches it as `crate::state::…` like every other
/// part of this store.
pub mod alarm_rule;

/// The one write that turns an alarm's ACTIONS on or off, which is a configuration write like
/// any other — the writer `EnableAlarmActions` and `DisableAlarmActions` share.
mod alarm_action_switch;

/// How a composite alarm's state is COMPUTED from the alarms its rule references: the
/// evaluation passes this store makes, and the one evaluation of one alarm they are made of.
mod composite_evaluation;

pub use alarm_rule::*;

/// The resource metrics configurations this store holds, and which resources CloudWatch
/// collects the detailed metrics one of them configures for. Re-exported below, so a handler
/// reaches them as `crate::state::…` like every other part of this store.
pub mod resource_metrics_configurations;

pub use resource_metrics_configurations::*;

/// The JSON document every alarm history item carries (`AlarmHistoryItem$HistoryData`), built
/// from the alarm as this store holds it. Re-exported below, so a handler reaches it as
/// `crate::state::…` like every other part of this store.
pub mod alarm_history_documents;

pub use alarm_history_documents::*;

/// The dashboard document this store holds for a dashboard — the submitted body completed with
/// the top-level members the service defaults — and how many bytes it holds, which is the size a
/// dashboard is listed with. Re-exported below, so a handler reaches it as `crate::state::…`
/// like every other part of this store.
pub mod dashboard_document;

pub use dashboard_document::*;

/// A dimension set, normalised: dimension name to value, ordered by name, so the same set
/// keys the same time series whatever order a request listed it in.
pub type DimensionSet = BTreeMap<String, String>;

/// The identity of one CloudWatch time series.
///
/// CloudWatch treats the dimension set as part of the metric's identity ("a metric is
/// uniquely defined by a name, a namespace, and zero or more dimensions"), which is why the
/// dimensions are in the key rather than on the datum.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MetricKey {
    /// The metric's namespace.
    pub namespace: String,
    /// The metric's name.
    pub metric_name: String,
    /// The metric's normalised dimension set.
    pub dimensions: DimensionSet,
}

/// One stored observation of a time series.
///
/// Every `PutMetricData` form folds into these four aggregate fields, so
/// `GetMetricStatistics` has a single aggregation path:
///
/// * a plain `Value` becomes `sample_count = 1`, `sum = minimum = maximum = value`;
/// * a `StatisticValues` statistic set is stored as given;
/// * each entry of `Values`/`Counts` becomes its own datum with `sample_count = count`,
///   `sum = value * count` and `minimum = maximum = value`, which keeps the individual
///   published values recoverable for percentile statistics — so an entry counted zero
///   times weights no sample and no sum into its window while the value it counts still
///   belongs to the span the window reports.
#[derive(Debug, Clone)]
pub struct StoredDatum {
    /// The observation's time stamp, as epoch seconds.
    pub timestamp_secs: f64,
    /// How many observations this datum stands for.
    pub sample_count: f64,
    /// The sum of the observations this datum stands for.
    pub sum: f64,
    /// The smallest of the observations this datum stands for.
    pub minimum: f64,
    /// The largest of the observations this datum stands for.
    pub maximum: f64,
    /// The unit the publisher declared, when it declared one.
    pub unit: Option<String>,
    /// The publisher's `StorageResolution`, in seconds (1 or 60).
    pub storage_resolution: i32,
}

/// The `StandardUnit` value a datapoint carries when its publisher declared no unit of its
/// own: `None`, the value the enumerated type declares for a measurement that HAS no unit
/// (`smithy_query(query="shape",shape="StandardUnit")`).
///
/// So "no unit" is a unit like any other here: it is its own storage bucket, a read naming it
/// selects exactly the datapoints published without one, and a read naming none reports them
/// under it.
pub const UNIT_NONE: &str = "None";

impl StoredDatum {
    /// The one value every observation in this datum took, when that value is known.
    ///
    /// `GetMetricStatistics` documents exactly when a stored aggregate still yields the
    /// individual values a percentile needs: "CloudWatch needs raw data points to calculate
    /// percentile statistics. If you publish data using a statistic set instead, you can
    /// only retrieve percentile statistics for this data if one of the following conditions
    /// is true: The SampleCount value of the statistic set is 1. The Min and the Max values
    /// of the statistic set are equal." `None` is an opaque aggregate whose individual
    /// values were never published, so no percentile over it can be computed rather than
    /// invented.
    #[allow(clippy::float_cmp)]
    pub fn single_value(&self) -> Option<f64> {
        if self.minimum == self.maximum {
            Some(self.minimum)
        } else if self.sample_count == 1.0 {
            Some(self.sum)
        } else {
            None
        }
    }

    /// The unit this datapoint is stored under: the one its publisher declared, and
    /// [`UNIT_NONE`] when it declared none.
    ///
    /// A datapoint has a unit whether or not its publisher named one, because the enumerated
    /// type has a value for "no unit" ([`UNIT_NONE`]): so a read selecting that value finds
    /// the datapoints published without one, and a read selecting none reports them under it.
    /// The one definition of a datapoint's unit, shared by every reader that selects on one
    /// and by the alarm evaluation that grades one, so none of them can disagree about which
    /// bucket a datapoint is in.
    pub fn unit(&self) -> &str {
        self.unit.as_deref().unwrap_or(UNIT_NONE)
    }

    /// The instant this datapoint is AGGREGATED at: the start of the one-minute bucket its own
    /// time stamp falls in for a datapoint published at REGULAR resolution, and its own time
    /// stamp for a high-resolution one.
    ///
    /// "Setting this to 1 specifies this metric as a high-resolution metric, so that CloudWatch
    /// stores the metric with sub-minute resolution down to one second. Setting this to 60
    /// specifies this metric as regular resolution, which CloudWatch stores at 1-minute
    /// resolution."
    /// (`smithy_query(query="doc",shape="MetricDatum",member="StorageResolution")`) — a
    /// regular-resolution datapoint HAS no sub-minute detail stored, so a read that asks for a
    /// sub-minute period cannot see one: the datapoint is aggregated in the minute it was
    /// published in, which is why such a read answers with whole-minute instants however short
    /// its period is. Only a high-resolution datapoint is aggregated at a finer granularity.
    ///
    /// The granularity is the datapoint's own declared `StorageResolution`, so one definition
    /// serves every reader that lays period windows over a series and the alarm evaluation that
    /// grades them.
    pub fn aggregated_instant(&self) -> f64 {
        let resolution = self.aggregated_span();
        if resolution <= 1.0 {
            return self.timestamp_secs;
        }
        (self.timestamp_secs / resolution).floor() * resolution
    }

    /// How long the span this datapoint is aggregated into lasts: its own declared
    /// `StorageResolution` in seconds — one minute for a regular-resolution datapoint, one
    /// second for a high-resolution one.
    ///
    /// Beside [`Self::aggregated_instant`], which is where that span begins, this is what says
    /// where it ENDS, and so which requested ranges it reaches into: a regular-resolution
    /// datapoint stands for the whole minute it is stored in, not for the instant it happened to
    /// be published at inside that minute.
    pub fn aggregated_span(&self) -> f64 {
        f64::from(self.storage_resolution).max(1.0)
    }
}

/// The basic statistics of a span of ONE series' datapoints.
///
/// One fold over the four aggregates every [`StoredDatum`] carries, so every reader that
/// aggregates a span of a series — `GetMetricStatistics`' per-period windows, and the
/// hourly load buckets Application Auto Scaling's predictive forecast is computed from —
/// computes a statistic the same way and the two cannot drift. The names are the model's
/// own `Statistic` enum values (`STATISTIC_VALUES`); the EXTENDED (percentile) statistics
/// are deliberately not part of this fold, because they need the individual published
/// values rather than these aggregates.
#[derive(Debug, Clone, Copy)]
pub struct BasicStatistics {
    /// How many observations the span stands for.
    pub sample_count: f64,
    /// The sum of those observations.
    pub sum: f64,
    /// The smallest of them, `f64::INFINITY` over no observation at all.
    pub minimum: f64,
    /// The largest of them, `f64::NEG_INFINITY` over no observation at all.
    pub maximum: f64,
}

/// The fold's identity: no observation, and the two infinities a min/max fold starts from.
impl Default for BasicStatistics {
    fn default() -> Self {
        Self {
            sample_count: 0.0,
            sum: 0.0,
            minimum: f64::INFINITY,
            maximum: f64::NEG_INFINITY,
        }
    }
}

impl BasicStatistics {
    /// Fold every datapoint of a span.
    pub fn of<'a>(data: impl IntoIterator<Item = &'a StoredDatum>) -> Self {
        let mut folded = Self::default();
        for datum in data {
            folded.add(datum);
        }
        folded
    }

    /// Fold one more datapoint into the span.
    pub fn add(&mut self, datum: &StoredDatum) {
        self.sample_count += datum.sample_count;
        self.sum += datum.sum;
        self.minimum = self.minimum.min(datum.minimum);
        self.maximum = self.maximum.max(datum.maximum);
    }

    /// The mean of the observations, when there is one: the sum over the sample count,
    /// which no observation at all does not have.
    pub fn average(&self) -> Option<f64> {
        let average = self.sum / self.sample_count;
        average.is_finite().then_some(average)
    }

    /// One statistic by the name the model gives it, or `None` for a name outside the basic
    /// five and for a statistic no observation in the span defines.
    pub fn named(&self, statistic: &str) -> Option<f64> {
        match statistic {
            "SampleCount" => Some(self.sample_count),
            "Sum" => Some(self.sum),
            "Average" => self.average(),
            "Minimum" => self.minimum.is_finite().then_some(self.minimum),
            "Maximum" => self.maximum.is_finite().then_some(self.maximum),
            _ => None,
        }
    }
}

/// The sub-minute `Period` values a metric may be read at: "For metrics with regular
/// resolution, a period can be as short as one minute (60 seconds) and must be a multiple of
/// 60. For high-resolution metrics that are collected at intervals of less than one minute,
/// the period can be 1, 5, 10, 20, 30, 60, or any multiple of 60." (`MetricStat$Period`,
/// `GetMetricStatisticsInput$Period`) — every other legal period is a multiple of 60.
pub const SUB_MINUTE_PERIODS: [i32; 5] = [1, 5, 10, 20, 30];

/// How many dimensions one metric may carry, and so how long any `Dimensions` collection of a
/// request about a metric may be: "You can use up to 30 dimensions per metric to further
/// clarify what data the metric collects" (`PutMetricData`), which the modelled dimension
/// lists state as `length 0..30` (`GetMetricStatisticsInput$Dimensions`,
/// `MetricDatum$Dimensions`).
pub const MAX_METRIC_DIMENSIONS: usize = 30;

/// How CloudWatch states a value it cannot accept, naming the request member path the value
/// arrived on.
///
/// A client acts on the member path: it is what locates the member that has to change. This
/// is the family this service answers an unusable input value in, as its recorded refusals
/// carry it, and it is here rather than in one handler because the refusal of a value the
/// boundary validator catches (`Service::override_refusal`) and the refusal of one a handler
/// catches have to read alike.
pub fn value_is_invalid_message(value: &str, parameter: &str) -> String {
    format!("The value {value} for parameter {parameter} is invalid.")
}

/// How CloudWatch states text outside the CHARACTER SET its member accepts: the request member
/// path the text arrived on, and nothing of the text itself.
///
/// A member documented as ASCII-only ("Dimension values must contain only ASCII characters […]
/// ASCII control characters are not supported as part of dimension values.", `Dimension$Value`)
/// is refused in its own class rather than in the unusable-value one
/// ([`value_is_invalid_message`]): the message is the only thing that tells a caller WHICH rule
/// its text broke, and "is invalid." could as well be a length or an empty-value fault. The
/// text is left out of the sentence — the bytes that broke the character set are the caller's
/// own and are not restated in the answer.
pub fn non_ascii_value_message(parameter: &str) -> String {
    format!("The value for parameter {parameter} contains non-ASCII characters.")
}

/// What the value half of that sentence states when the request supplied NO value to state.
///
/// The sentence quotes the value the request carried, bare — so a refusal about a parameter
/// supplied with no characters has nothing to put in that half, and CloudWatch answers it with
/// the template's own positional placeholder, left as written. It is fixed text of that
/// refusal class, exactly as the surrounding words are, and the only variable part of such a
/// sentence stays the member path.
pub const NO_SUBMITTED_VALUE: &str = "{1}";

/// How CloudWatch states a value outside the SET its member accepts: the member path and the
/// whole accepted set, and nothing of the submitted value.
///
/// The set is what a client repairs the request from — the message is only actionable when it
/// enumerates the legal values — so it is passed in from the declaration that owns it (an
/// enumerated member's own value set, as the model declares it) rather than written here. HOW
/// that set is spelled is the service's own ([`announced_set`]): a set this service is recorded
/// announcing in an order or a bracket form of its own is spelled that way, and every other one
/// is spelled in the order the declaration holds, bare.
pub fn value_in_set_message(parameter: &str, allowed: &[String]) -> String {
    format!(
        "The parameter {parameter} must be a value in the set {}.",
        announced_set(allowed)
    )
}

/// One set of accepted values AS THIS SERVICE ANNOUNCES IT: the values in the order it emits
/// them, and the bracket form it emits them in.
struct AnnouncedSet {
    /// The accepted values, in the order the service lists them.
    values: &'static [&'static str],
    /// Whether each bracket carries one space inside it.
    padded: bool,
}

impl AnnouncedSet {
    /// Whether this is the announcement of `values`: the same values, in whatever order the
    /// caller holds them — the announcement's own order is the point of it, so it cannot be the
    /// key as well.
    fn announces(&self, values: &[String]) -> bool {
        values.len() == self.values.len()
            && values
                .iter()
                .all(|value| self.values.contains(&value.as_str()))
    }

    /// The set as the service writes it: the values comma-and-space joined inside its brackets.
    fn rendered(&self) -> String {
        let listed = self.values.join(", ");
        if self.padded {
            format!("[ {listed} ]")
        } else {
            format!("[{listed}]")
        }
    }
}

/// `allowed` as this service announces it.
///
/// Neither the order a set is listed in nor the padding of its brackets is derivable from the
/// declaration that owns the set: both are properties of the service's own renderer, recorded
/// from what it answers. So a set with a recorded announcement is spelled from it, matched by
/// the set itself rather than by the member path, so that every member accepting the same
/// values announces them alike; any other set is spelled in the order its declaration holds,
/// inside bare brackets.
fn announced_set(allowed: &[String]) -> String {
    ANNOUNCED_SETS
        .iter()
        .find(|announced| announced.announces(allowed))
        .map_or_else(|| format!("[{}]", allowed.join(", ")), AnnouncedSet::rendered)
}

/// Every set this service is recorded announcing other than bare and in declaration order.
const ANNOUNCED_SETS: &[AnnouncedSet] = &[MEASUREMENT_UNITS, STORAGE_RESOLUTIONS];

/// How this service announces the unit a measurement is expressed in — the value set
/// `StandardUnit` declares (`smithy_query(query="shape",shape="StandardUnit")`), which every
/// `Unit` member targets — in the order it lists them, which the order the model declares them
/// in is not, inside padded brackets.
const MEASUREMENT_UNITS: AnnouncedSet = AnnouncedSet {
    values: &[
        "Megabits",
        "Terabits",
        "Gigabits",
        "Count",
        "Bytes",
        "Gigabytes",
        "Gigabytes/Second",
        "Kilobytes",
        "Kilobits/Second",
        "Terabytes",
        "Terabits/Second",
        "Bytes/Second",
        "Percent",
        "Megabytes",
        "Megabits/Second",
        "Milliseconds",
        "Microseconds",
        "Kilobytes/Second",
        "Gigabits/Second",
        "Megabytes/Second",
        "Bits",
        "Bits/Second",
        "Count/Second",
        "Seconds",
        "Kilobits",
        "Terabytes/Second",
        "None",
    ],
    padded: true,
};

/// How this service announces the resolutions a datum may be stored at ("Valid values are 1 and
/// 60", `MetricDatum$StorageResolution`): the two values, inside padded brackets.
const STORAGE_RESOLUTIONS: AnnouncedSet = AnnouncedSet {
    values: &["1", "60"],
    padded: true,
};

/// How CloudWatch states a read whose range ends no later than it starts: the two members, in
/// the order the requirement between them reads, and nothing of the instants submitted.
///
/// A range is half-open and read forwards, so a request whose `EndTime` is not after its
/// `StartTime` names no window at all. Shared by every read that takes a range, so the one
/// requirement is stated in one sentence.
pub fn range_order_message() -> String {
    format!("The parameter {START_TIME} must be less than the parameter {END_TIME}.")
}

/// How CloudWatch states a read whose range ends exactly where it starts: the two members and
/// the requirement that they differ, and nothing of the instant submitted.
///
/// A range that begins at the moment it ends names NO window — not a backwards one
/// ([`range_order_message`]) — and the layer that judges the SHAPE of a request is the one that
/// says so, which is why the sentence carries that layer's terminator
/// ([`request_validation_message`]). Shared by every read that takes a range, so the one
/// requirement is stated in one sentence.
pub fn equal_range_message() -> String {
    request_validation_message(&format!(
        "The parameter {START_TIME} must not equal parameter {END_TIME}."
    ))
}

/// How the REQUEST-VALIDATION layer states a read whose range runs BACKWARDS: the member that
/// has to come later and the member it has to come after, and nothing of the instants submitted.
///
/// The same requirement [`range_order_message`] states, worded from the END's side and carrying
/// the terminator of the layer that states it ([`request_validation_message`]) — which is the
/// layer a read whose model declares none of this service's parameter faults answers EVERY input
/// refusal in (`crate::ops::get_metric_data`). Shared, so the two readings of one requirement
/// cannot drift.
pub fn end_after_start_message() -> String {
    request_validation_message(&format!(
        "The parameter {END_TIME} must be greater than {START_TIME}."
    ))
}

/// How CloudWatch states a parameter that may not carry one particular value: the parameter and
/// the value it may not be, and nothing else of the request.
///
/// The sibling of [`greater_than_bound_message`] for the one value a bound's own edge excludes: a
/// count that must be positive is refused against the BOUND when it is below it and against this
/// value when it IS it, which is why the two sentences are two.
pub fn must_not_equal_message(parameter: &str, value: &str) -> String {
    format!("The parameter {parameter} must not equal {value}.")
}

/// How CloudWatch states a parameter that has to be ABOVE a bound: the parameter and the bound,
/// and nothing of the value submitted.
pub fn greater_than_bound_message(parameter: &str, bound: &str) -> String {
    format!("The parameter {parameter} must be greater than {bound}.")
}

/// The member a read's range starts at, as that sentence names it.
pub const START_TIME: &str = "StartTime";

/// The member it ends before.
pub const END_TIME: &str = "EndTime";

/// How CloudWatch states a DATE range whose start is not before its end: the two instants the
/// request named, written as this service writes an instant inside a refusal
/// ([`utc_instant`]), and the requirement between them.
///
/// The members a date range arrives on carry whole DATES rather than a window's bounds
/// (`DescribeAlarmHistoryInput$StartDate`, `$EndDate`), and the refusal names the two moments
/// instead of the two member names: which bound is wrong is not derivable from the member
/// names alone. Fixed text apart from those two instants, which come from the request.
pub fn date_range_order_message(start: &str, end: &str) -> String {
    format!("Start date {start} must be before end date {end}")
}

/// Why `instant` is not a moment a metric read can name, or `None` when it is.
///
/// The instants CloudWatch accepts on a timestamp member span the calendar it represents, from
/// the first moment of 1700 to the last second of 9999 ([`EARLIEST_READABLE_SECS`],
/// [`LATEST_READABLE_SECS`]); a request naming a moment outside that span names no instant the
/// service can read, so it is refused as the bad parameter value it is rather than answered with
/// an empty window. The sentence names the member the moment arrived on and the two ends of the
/// span, written as CloudWatch writes them, and nothing of the moment submitted.
///
/// Shared by every read that takes a range, so one span bounds them all.
pub fn instant_range_error(parameter: &str, instant: f64) -> Option<String> {
    (!(EARLIEST_READABLE_SECS..=LATEST_READABLE_SECS).contains(&instant)).then(|| {
        format!(
            "The parameter {parameter} must be a value between {EARLIEST_READABLE_INSTANT} and \
             {LATEST_READABLE_INSTANT}."
        )
    })
}

/// The first moment a metric read can name, in epoch seconds: midnight UTC on 1 January 1700.
/// The suite that pins the span renders it back through this service's own clock
/// ([`rfc3339`]), so the number and the instant the sentence names cannot drift apart.
pub const EARLIEST_READABLE_SECS: f64 = -8_520_336_000.0;

/// The last moment it can name: the final second of 9999, UTC.
pub const LATEST_READABLE_SECS: f64 = 253_402_300_799.0;

/// How the refusal writes the first of those two moments.
const EARLIEST_READABLE_INSTANT: &str = "Fri Jan 01 00:00:00 UTC 1700";

/// How it writes the last.
const LATEST_READABLE_INSTANT: &str = "Fri Dec 31 23:59:59 UTC 9999";

/// `secs` as CloudWatch writes an instant inside a REFUSAL, or `None` for a moment outside the
/// calendar the renderer represents.
///
/// The two sentences above write their bounds in this form — the weekday and month in English,
/// the day of the month zero-padded, the zone written out, then the year — and a refusal that
/// names an instant the REQUEST carried writes it the same way
/// ([`date_range_order_message`]), so one renderer answers for both and the two cannot drift.
/// It is not the form the modelled timestamp type reports an instant in ([`rfc3339`]): a
/// document's instants are the model's, and a refusal's sentence is the service's own.
///
/// The calendar arithmetic is the maintained date library's, as every other instant this crate
/// derives is.
pub fn utc_instant(secs: f64) -> Option<String> {
    #[allow(clippy::cast_possible_truncation)]
    let whole_seconds = secs.floor() as i64;
    let at = ::chrono::DateTime::from_timestamp(whole_seconds, 0)?;
    Some(at.format(REFUSAL_INSTANT_FORMAT).to_string())
}

/// The form [`utc_instant`] writes: `EEE MMM dd HH:mm:ss 'UTC' yyyy`, in the date library's own
/// field spelling.
const REFUSAL_INSTANT_FORMAT: &str = "%a %b %d %H:%M:%S UTC %Y";

/// How CloudWatch states a request parameter whose VALUE it cannot use at all, naming the
/// parameter in the spelling the wire gives it and nothing of the value: the whole sentence is
/// fixed apart from the parameter.
///
/// The form a metric LISTING refuses a filter it cannot apply in — a window to filter recent
/// activity by that is not one it offers — where the request-validation layer would have
/// enumerated the declared set instead.
pub fn request_parameter_invalid_message(parameter: &str) -> String {
    format!("Request parameter {parameter} value is invalid")
}

/// How CloudWatch states a request parameter it cannot READ AT ALL, naming the parameter in the
/// spelling the wire gives it and nothing of the value: the whole sentence is fixed apart from
/// the parameter.
///
/// The sibling of [`request_parameter_invalid_message`], for a parameter whose value the service
/// never gets as far as judging — an opaque cursor it did not mint, which carries no position in
/// any enumeration — where that one states a value the service read and cannot use.
pub fn parameter_invalid_message(parameter: &str) -> String {
    format!("Request parameter {parameter} is invalid")
}

/// The member every paginated read carries a cursor on, as a refusal names it: the member name
/// the model declares (`ListMetricsInput$NextToken`).
pub const NEXT_TOKEN_PARAMETER: &str = "NextToken";

/// How CloudWatch refuses a pagination token it did not issue, where the refusal is one of the
/// service's PARAMETER faults: the fixed sentence for a parameter it cannot read
/// ([`parameter_invalid_message`]), naming the member the token arrived on.
///
/// Shared so no two such reads word one unusable token differently. A read whose model declares
/// the token error of its own answers THAT instead — `InvalidNextToken`, whose recorded refusal
/// carries an empty message (`crate::ops::get_metric_data`) — and the Contributor Insights
/// listings state the coded form their own recordings show
/// ([`insight_rule_records::invalid_page_token_message`]).
pub fn unusable_page_token_message() -> String {
    parameter_invalid_message(NEXT_TOKEN_PARAMETER)
}

/// How CloudWatch states a value it understands but cannot serve on the member it arrived on —
/// a statistic name that is not of the kind its member computes, say: the value, because which
/// one of a collection was rejected is not derivable from the member path alone, and the path.
pub fn value_not_supported_message(value: &str, parameter: &str) -> String {
    format!("The value {value} for parameter {parameter} is not supported.")
}

/// How CloudWatch states a value outside the set a named parameter supports: the value it was
/// given, the parameter, and the whole supported set.
///
/// The form for a parameter whose admissible values are a SERVICE rule the model cannot express
/// — a member modelled as a plain string, so the constraint walk never sees the set — which is
/// why the sentence has to carry the set itself: the value tells the caller what it sent, and
/// the bracketed set what it may send instead. Everything but the value and the parameter is
/// fixed text.
pub fn value_not_supported_for_parameter_message(
    value: &str,
    parameter: &str,
    supported: &[&str],
) -> String {
    format!(
        "The value {value} is not supported for {parameter} parameter. Supported values are [{}].",
        supported.join(", ")
    )
}

/// How CloudWatch states an OPTION outside the set a named parameter offers: the option it was
/// given, the parameter, and the options it offers written as prose ([`conjoined`]).
///
/// The sibling of [`value_not_supported_for_parameter_message`] for a parameter whose set is a
/// handful of named behaviours rather than a list of values; fixed text apart from the option
/// and the parameter.
pub fn option_not_supported_message(value: &str, parameter: &str, options: &[&str]) -> String {
    format!(
        "Option {value} is not supported. Supported options for parameter {parameter} are {}.",
        conjoined(options)
    )
}

/// `values` written as prose: comma-separated, with the last joined by `and`.
pub fn conjoined(values: &[&str]) -> String {
    match values {
        [] => String::new(),
        [only] => (*only).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// How CloudWatch states a count member that may not exceed another count member of the same
/// request: the two members and the relation between them, in the words the bounded member's
/// own documentation states it in ("Must be less than or equal to QueryResultsToEvaluate.",
/// `smithy_query(query="doc",shape="PutLogAlarmInput",member="QueryResultsToAlarm")`).
///
/// Wholly fixed text apart from the member names: what has to change is the relation between
/// the two values, not either value, so neither is echoed.
pub fn at_most_message(member: &str, bound: &str) -> String {
    format!("{member} must be less than or equal to {bound}")
}

/// How CloudWatch states a member given a name that is no statistic of its grammar: the member
/// path, and nothing of the value — the member is what a client repairs.
///
/// The request-validation layer renders it, so the sentence carries that layer's terminator
/// ([`request_validation_message`]).
pub fn not_a_valid_statistic_message(parameter: &str) -> String {
    request_validation_message(&format!(
        "The value for parameter {parameter} is not a valid statistic."
    ))
}

/// How CloudWatch states a member of one element of a list that arrived with NO VALUE: the
/// member path the walk spells, and the constraint it broke.
pub fn member_must_not_be_null_message(parameter: &str) -> String {
    format!("Value null at '{parameter}' failed to satisfy constraint: Member must not be null")
}

/// The path such a refusal names a member INSIDE one element of a list by: the list, the
/// element's ZERO-based position, the collection step, and the member of the element.
pub fn element_member_path(list: &str, position: usize, member: &str) -> String {
    format!("{list}.{position}.{COLLECTION_STEP}.{member}")
}

/// How CloudWatch states a request naming BOTH of the two members an operation takes a
/// statistic on — `Statistic`, which names one of the basic five, and `ExtendedStatistic`,
/// which names a percentile: the operation the request was made against, then how many of the
/// two it may carry ([`AT_MOST_ONE_STATISTIC`], [`ONLY_ONE_STATISTIC`]).
///
/// One statistic is what such a request asks the service to fold its windows by, so naming two
/// of them asks for two different answers at once; the sentence is fixed apart from the
/// operation, and the closing clause is the one the operation is recorded stating.
pub fn both_statistics_message(operation: &str, allowance: &str) -> String {
    format!(
        "{operation} request can not be made with both Statistic and ExtendedStatistic \
         parameters. {allowance} of them should be present"
    )
}

/// How a metric READ closes that sentence.
pub const AT_MOST_ONE_STATISTIC: &str = "No more than one";

/// How an alarm WRITE closes it.
pub const ONLY_ONE_STATISTIC: &str = "Only one";

/// The path a refusal of one ELEMENT of a request's list member names it by: the list, the
/// collection step, and the element's 1-based position inside it.
pub fn list_element_path(list: &str, position: usize) -> String {
    format!("{list}.{COLLECTION_STEP}.{position}")
}

/// The same path extended by the step CloudWatch's parameter walk names a list's own TARGET
/// shape with, which the refusals of a value inside a list carry after the position
/// (`Statistics.member.1.<list element>`).
pub fn list_target_path(element_path: &str) -> String {
    format!("{element_path}.{LIST_TARGET_STEP}")
}

/// That step, as CloudWatch spells it: a list's target shape has no member name of its own, so
/// the walk names it by what it IS.
const LIST_TARGET_STEP: &str = "<list element>";

/// How CloudWatch states a collection carrying more entries than its cap: the member and the
/// cap, and nothing of the entries themselves.
pub fn collection_too_large_message(collection: &str, cap: usize) -> String {
    format!("The collection {collection} must not have a size greater than {cap}.")
}

/// How CloudWatch states a request carrying two members that cannot be served together.
pub fn mutually_exclusive_message(first: &str, second: &str) -> String {
    format!(
        "The parameters {first} and {second} are mutually exclusive and you have specified both."
    )
}

/// How CloudWatch states a request carrying NEITHER of two members one of which it needs.
pub fn one_of_required_message(first: &str, second: &str) -> String {
    format!("At least one of the parameters {first} and {second} must be specified.")
}

/// How CloudWatch states a parameter it needs that the request did not supply, naming the
/// request member path it was looked for at.
///
/// Beside the other parameter sentences rather than in one handler, for the same reason they
/// are: a parameter the boundary validator finds unsupplied
/// (`Service::override_refusal`) and one a handler finds unsupplied have to read alike.
pub fn parameter_required_message(parameter: &str) -> String {
    format!("The parameter {parameter} is required.")
}

/// How CloudWatch states a value that does not match the grammar its member accepts: the
/// request member path and the expression the value had to match.
///
/// The expression is what a client re-validates against locally, which is why it is quoted
/// rather than described.
pub fn value_pattern_message(parameter: &str, pattern: &str) -> String {
    request_validation_message(&format!(
        "The value for parameter {parameter} is not matching the expected pattern {pattern}."
    ))
}

/// How CloudWatch states a collection whose entries repeat a value that has to identify each
/// of them: the member those values are of, and the collection they are in — the whole
/// sentence, since neither the repeated value nor the positions carrying it are named.
pub fn values_not_unique_message(member: &str, collection: &str) -> String {
    request_validation_message(&format!(
        "The values for parameter {member} in {collection} are not unique."
    ))
}

/// One sentence as the REQUEST-VALIDATION layer in front of the service writes it: the
/// sentence, then the terminator every message that layer renders ends with.
///
/// The layer that judges the SHAPE of a request — the grammar of a parameter, the uniqueness
/// of the values that identify a collection's entries, two members of one object that exclude
/// each other — ends its message with a newline, which a client reads back as part of the
/// message. A refusal the SERVICE itself makes, about a precondition between the resources it
/// holds, carries no terminator, so this is applied where that layer's own sentences are
/// rendered rather than to every refusal of the class.
pub fn request_validation_message(sentence: &str) -> String {
    format!("{sentence}{MESSAGE_TERMINATOR}")
}

/// What the request-validation layer ends each of its messages with.
const MESSAGE_TERMINATOR: &str = "\n";

/// The grammar the id of a query inside a `MetricDataQuery` array must match.
///
/// "The valid characters are letters, numbers, and underscore. The first character must be a
/// lowercase letter." (`MetricDataQuery$Id`) — the member carries no modelled `@pattern`, so
/// no boundary validator refuses an id outside the grammar before a handler runs, and the
/// expression is stated here once: it is both what [`is_metric_query_id`] judges and what the
/// refusal publishes to a client.
pub const METRIC_QUERY_ID_PATTERN: &str = "^[a-z][a-zA-Z0-9_]*$";

/// Whether `id` is a query id the grammar [`METRIC_QUERY_ID_PATTERN`] admits: a lowercase
/// letter, then letters, digits and underscores.
pub fn is_metric_query_id(id: &str) -> bool {
    let mut characters = id.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// The member of a query a refusal of its id names, as the sentence spells it.
pub const QUERY_ID_MEMBER: &str = "id";

/// The request member path a refusal NAMES, built from the path the validating walk spells.
///
/// The walk spells a member in lowerCamel and an element of a list as `<position>.member`
/// (`vendor/smithy-schema-server`'s `path` module); a query-protocol service names the same
/// position `Member.member.<position>`, in the member names its model declares. One
/// conversion, so a refusal from the boundary and one from a handler
/// ([`value_is_invalid_message`]) name the same member the same way.
pub fn query_parameter_path(path: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    let mut position: Option<&str> = None;
    for segment in path.split('.') {
        if !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()) {
            position = Some(segment);
        } else if segment == COLLECTION_STEP {
            segments.push(COLLECTION_STEP.to_string());
            if let Some(index) = position.take() {
                segments.push(index.to_string());
            }
        } else {
            segments.push(upper_camel(segment));
        }
    }
    if let Some(index) = position {
        segments.push(index.to_string());
    }
    segments.join(".")
}

/// The segment both path spellings use for the step from a collection into one of its
/// elements.
const COLLECTION_STEP: &str = "member";

/// One path segment as a model names the member: the first character upper-cased, the rest as
/// it stands (a model's member names are already camel-cased).
fn upper_camel(segment: &str) -> String {
    let mut characters = segment.chars();
    match characters.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + characters.as_str(),
        None => String::new(),
    }
}

/// Why `period` is not a granularity a metric can be read at, or `None` when it is. Shared
/// by every operation that takes a `Period`, so one rule answers them all; each maps the
/// message onto the parameter error ITS model declares.
///
/// A period is a span of seconds, so it is at least one — the model says so (`Period` carries
/// `range min 1`) and so do the members above. Stated here as well, so the rule the windows
/// are built on does not depend on the boundary validator having run.
///
/// The REQUIREMENT a period broke is what CloudWatch states, and which of the three it is
/// depends on where the period sits. "For metrics with regular resolution, a period can be as
/// short as one minute (60 seconds) and must be a multiple of 60. For high-resolution metrics
/// […] the period can be 1, 5, 10, 20, 30, 60, or any multiple of 60" (`MetricStat$Period`) —
/// so a period BELOW a minute is admitted only as one of the enumerated sub-minute
/// granularities, and such a value is stated against that SET ([`SUB_MINUTE_PERIODS`], the only
/// granularities shorter than a minute there are), while a period of a minute or more is
/// admitted as any whole number of minutes and is stated against that multiple. A period at or
/// below zero is neither: a granularity is a span of seconds, so a value naming no span at all
/// is stated against the bound it broke ([`non_positive_period_message`]) rather than against a
/// set or a step it could never have belonged to.
pub fn period_error(period: i32) -> Option<String> {
    period_requirement(period).map(|requirement| {
        period_sentence(
            PERIOD_PARAMETER,
            requirement,
            &announced_set(&sub_minute_periods()),
        )
    })
}

/// The same requirement as the REQUEST-VALIDATION layer in front of the service states it: the
/// member PATH the period arrived on, the sub-minute set inside that layer's padded brackets, and
/// the terminator every sentence it renders ends with ([`request_validation_message`]).
///
/// The requirement itself is the one shared rule's ([`period_error`]) — what differs is the layer
/// stating it, which is a property of the OPERATION: a read whose model declares none of this
/// service's parameter faults answers every input refusal in this class
/// (`crate::ops::get_metric_data`), and names the member by the request path it arrived on
/// because one request may carry a period per query.
pub fn period_validation_error(parameter: &str, period: i32) -> Option<String> {
    period_requirement(period).map(|requirement| {
        request_validation_message(&period_sentence(
            parameter,
            requirement,
            &padded_set(&sub_minute_periods()),
        ))
    })
}

/// Which of the three requirements `period` broke, or `None` when it broke none.
#[derive(Debug, Clone, Copy)]
enum PeriodRequirement {
    /// A span of seconds is a POSITIVE number of them.
    APositiveSpan,
    /// Below a minute, the granularities there are are the enumerated ones.
    OneOfTheSubMinuteGranularities,
    /// From a minute up, a granularity is a whole number of minutes.
    AWholeNumberOfMinutes,
}

/// Why `period` is not a granularity a metric can be read at, as the REQUIREMENT it broke.
fn period_requirement(period: i32) -> Option<PeriodRequirement> {
    let documented = period >= SHORTEST_PERIOD_SECS
        && (SUB_MINUTE_PERIODS.contains(&period) || period % REGULAR_PERIOD_SECS == 0);
    if documented {
        return None;
    }
    if period < SHORTEST_PERIOD_SECS {
        return Some(PeriodRequirement::APositiveSpan);
    }
    if period < REGULAR_PERIOD_SECS {
        return Some(PeriodRequirement::OneOfTheSubMinuteGranularities);
    }
    Some(PeriodRequirement::AWholeNumberOfMinutes)
}

/// One of those requirements as a sentence about the member at `parameter`, with the sub-minute
/// set spelled as `set` — the bracket form belongs to the layer stating the sentence, not to the
/// requirement.
fn period_sentence(parameter: &str, requirement: PeriodRequirement, set: &str) -> String {
    match requirement {
        PeriodRequirement::APositiveSpan => {
            greater_than_bound_message(parameter, &NO_SPAN_AT_ALL.to_string())
        }
        PeriodRequirement::OneOfTheSubMinuteGranularities => {
            format!("The parameter {parameter} must be a value in the set {set}.")
        }
        PeriodRequirement::AWholeNumberOfMinutes => {
            format!("The parameter {parameter} must be a multiple of {REGULAR_PERIOD_SECS}.")
        }
    }
}

/// The sub-minute granularities as a refusal lists them ([`SUB_MINUTE_PERIODS`]).
fn sub_minute_periods() -> Vec<String> {
    SUB_MINUTE_PERIODS.iter().map(i32::to_string).collect()
}

/// `values` inside PADDED brackets: the bracket form the request-validation layer announces a set
/// in, beside the bare one the parameter faults announce ([`announced_set`]).
fn padded_set(values: &[String]) -> String {
    format!("[ {} ]", values.join(", "))
}

/// The granularity every regular-resolution metric is stored at, in seconds — a minute, which is
/// also the step a longer period has to be a whole number of.
const REGULAR_PERIOD_SECS: i32 = 60;

/// The shortest span a period can name: one second, the minimum the member itself declares
/// (`Period` carries `range min 1`). A value below it names no span of time at all.
const SHORTEST_PERIOD_SECS: i32 = 1;

/// How CloudWatch states a period that names no span at all: the member and the bound a span of
/// seconds has to be above, and nothing of the submitted value.
///
/// Wholly fixed text apart from the member — a period at or under zero broke the same bound
/// whatever its value — and the member is the one every operation that takes a period spells it
/// with ([`PERIOD_PARAMETER`]).
pub fn non_positive_period_message() -> String {
    greater_than_bound_message(PERIOD_PARAMETER, &NO_SPAN_AT_ALL.to_string())
}

/// The bound that sentence states: a span of seconds is a positive number of them.
const NO_SPAN_AT_ALL: i32 = 0;

/// The request member a period arrives on, as every operation that takes one spells it
/// (`GetMetricStatisticsInput$Period`, `MetricStat$Period`, `MetricDataQuery$Period`).
const PERIOD_PARAMETER: &str = "Period";

/// How long a datapoint stays readable at a SUB-MINUTE period: "Data points with a period of
/// less than 60 seconds are available for 3 hours." (`GetMetricStatistics`,
/// `GetMetricData`)
pub const SUB_MINUTE_RETENTION_SECS: f64 = 3.0 * 60.0 * 60.0;

/// How long a datapoint stays readable at a ONE-HOUR period: "Data points with a period of
/// 3600 seconds (1 hour) are available for 455 days (15 months)." — past it a datapoint is
/// readable at no granularity at all.
pub const ONE_HOUR_RETENTION_SECS: f64 = 455.0 * 24.0 * 60.0 * 60.0;

/// Whether a datapoint stamped `timestamp_secs` is still readable at `period` seconds of
/// granularity at the instant `now`.
///
/// CloudWatch keeps a series in coarser and coarser resolution as it ages, and a read sees an
/// aged datapoint only at a granularity whose own tier still holds it: "Data points with a
/// period of less than 60 seconds are available for 3 hours. […] Data points with a period of
/// 60 seconds (1-minute) are available for 15 days. Data points with a period of 300 seconds
/// (5-minute) are available for 63 days. Data points with a period of 3600 seconds (1 hour)
/// are available for 455 days (15 months). Data points that are initially published with a
/// shorter period are aggregated together for long-term storage." The same rule is stated
/// from the request's side on the readers' `Period` member — "Start time between 3 hours and
/// 15 days ago - Use a multiple of 60 seconds (1 minute). Start time between 15 and 63 days
/// ago - Use a multiple of 300 seconds (5 minutes). Start time greater than 63 days ago - Use
/// a multiple of 3600 seconds (1 hour)" — and judging each DATAPOINT by its own age is what
/// makes a range that crosses a tier boundary answer with the part that survives.
///
/// Shared by every read that lays period windows over a range, so one rule decides what any
/// of them can still see.
pub fn retained_at_period(timestamp_secs: f64, period: i32, now: f64) -> bool {
    let age = now - timestamp_secs;
    // A multiple of the tier's own granularity is what the aggregated tier can be read at;
    // the youngest tier is readable at every granularity a read may ask for.
    let multiple_of = |granularity: i32| period % granularity == 0;
    if age <= SUB_MINUTE_RETENTION_SECS {
        true
    } else if age <= FIFTEEN_DAYS_SECS {
        multiple_of(60)
    } else if age <= SIXTY_THREE_DAYS_SECS {
        multiple_of(300)
    } else if age <= ONE_HOUR_RETENTION_SECS {
        multiple_of(3_600)
    } else {
        false
    }
}

/// Whether a read of `period`-wide windows over a range beginning at `requested_start` asks for
/// a granularity that range can be read at.
///
/// The rule is stated from the request's side on both readers' own `Period` member: "If the
/// StartTime parameter specifies a time stamp that is greater than 3 hours ago, you must
/// specify the period as follows or no data points in that time range is returned: Start time
/// between 3 hours and 15 days ago - Use a multiple of 60 seconds (1 minute). Start time
/// between 15 and 63 days ago - Use a multiple of 300 seconds (5 minutes). Start time greater
/// than 63 days ago - Use a multiple of 3600 seconds (1 hour)."
/// (`GetMetricStatisticsInput$Period`, in the same words on `MetricStat$Period`) — a request at
/// a finer granularity than its start time's tier is stored at asks for a resolution nothing in
/// that range is kept at, so the read answers with no data point for the range.
///
/// The start time is CLAMPED to the retention horizon first: "Data points with a period of 3600
/// seconds (1 hour) are available for 455 days (15 months)" ([`ONE_HOUR_RETENTION_SECS`]) is as
/// far back as a series is held at all, so the documented bands cover every start time that
/// could select a tier and a range beginning before the horizon begins, for this rule, AT the
/// horizon. What decides the granularity is the part of the range that can hold a datapoint —
/// so a request for several years of history at an hourly granularity is answered with the
/// history there is, rather than with nothing because its start reaches past where any tier
/// ends.
///
/// Shared by both readers, so a range and a granularity mean the same thing to each of them.
pub fn granularity_available_from(requested_start: f64, period: i32, now: f64) -> bool {
    let horizon = now - ONE_HOUR_RETENTION_SECS;
    retained_at_period(requested_start.max(horizon), period, now)
}

/// How far back a read of `period`-wide windows can still see a datapoint, in seconds.
///
/// The span of the youngest retention tier `period` can be read out of
/// ([`retained_at_period`]): a datapoint older than this is held at no granularity `period` is a
/// multiple of, so no window of that width can report it. The ONE place that span is named, so a
/// read that judges each datapoint by its own age and a reader that resolves the part of a wide
/// range it can answer over agree about where that part begins.
#[must_use]
pub fn retention_secs_at_period(period: i32) -> f64 {
    let multiple_of = |granularity: i32| period % granularity == 0;
    if multiple_of(3_600) {
        ONE_HOUR_RETENTION_SECS
    } else if multiple_of(300) {
        SIXTY_THREE_DAYS_SECS
    } else if multiple_of(60) {
        FIFTEEN_DAYS_SECS
    } else {
        SUB_MINUTE_RETENTION_SECS
    }
}

/// Fold one series' datapoints into the `period`-wide windows of `[start, end)`, keyed by the
/// window's index from `start` and by the UNIT the datapoints in it were published with.
///
/// `start` is INCLUSIVE and `end` EXCLUSIVE, as both readers' members document, and what the
/// range selects is every datapoint whose STORED SPAN — the span its own `StorageResolution`
/// aggregates it into ([`StoredDatum::aggregated_instant`] to that instant plus
/// [`StoredDatum::aggregated_span`]): the whole minute for a regular-resolution datapoint and
/// its own second for a high-resolution one — reaches into `[start, end)`. A regular-resolution
/// datapoint stands for the minute it is stored in rather than for the instant inside that
/// minute it happened to be published at, so a range that opens or closes part way through that
/// minute holds it, and it is reported under the whole minute — which may be an instant before
/// the range's own start, that minute having no other instant to be reported at.
///
/// A period FINER than the span a datapoint is stored at can only be answered with that whole
/// span's aggregate, and it IS answered with it, at the start of the span the datapoint is
/// stored in: "For metrics with regular resolution, a period can be as short as one minute (60
/// seconds) and must be a multiple of 60. For high-resolution metrics that are collected at
/// intervals of less than one minute, the period can be 1, 5, 10, 20, 30, 60, or any multiple of
/// 60. High-resolution metrics are those metrics stored by a `PutMetricData` call that includes a
/// `StorageResolution` of 1 second." (`GetMetricStatisticsInput$Period`) — a read asking for a
/// granularity the series does not hold is answered at the granularity it DOES hold rather than
/// with nothing, so a regular-resolution datapoint is reported to a read at EVERY period finer
/// than the minute it is stored at — the one-second period included — exactly as it is reported
/// at that minute itself.
///
/// No period withholds a datapoint for being asked at a granularity the series does not keep,
/// and neither does a span the clock has not yet left: a read answers from the aggregate the
/// store holds at the instant it is served ("CloudWatch stores the metric with sub-minute
/// resolution down to one second" only where the publisher asked for it,
/// `MetricDatum$StorageResolution`), and a later observation published into the same span is
/// answered by a later read. A client cannot tell a series with no data in a window from a
/// window answered at a period the store aggregates coarser, so the datapoint the store holds
/// is always reported.
///
/// A window holding no datapoint is never inserted, so what this allocates is bounded by the
/// datapoints the series holds in the range rather than by the range the request spans. A
/// datapoint the retention tier of `period` no longer holds is not in any window
/// ([`retained_at_period`]). A window whose datapoints stand for no SAMPLE is dropped as well:
/// it defines no statistic of the series.
///
/// The unit is part of the key because it is part of a datapoint's identity: "If you omit
/// Unit, all data that was collected with any unit is returned, along with the corresponding
/// units that were specified when the data was reported to CloudWatch."
/// (`GetMetricStatisticsInput$Unit`) — observations published at one instant under different
/// units are different series, so they fold into different windows and never into a
/// cross-unit aggregate.
///
/// `unit` is the caller's unit filter: "If you specify a unit, the operation returns only
/// data that was collected with that unit specified. […] CloudWatch does not perform unit
/// conversions." A request naming none takes every datapoint. A datapoint's own unit is the
/// one its publisher declared, or [`UNIT_NONE`] when it declared none
/// ([`StoredDatum::unit`]), so both halves of the selection read the same unit.
pub fn windows_by_unit<'a>(
    data: &'a [StoredDatum],
    start: f64,
    end: f64,
    period: i32,
    unit: Option<&str>,
    now: f64,
) -> BTreeMap<(i64, &'a str), Vec<&'a StoredDatum>> {
    // The window width, guarded exactly as the sibling that lays the same windows out guards
    // it ([`rounded_start`]): a non-positive period is refused at the request boundary
    // before any read reaches here, and the guard keeps the two helpers' notion of a window's
    // width one notion rather than an invariant each assumes separately.
    let span = f64::from(period.max(1));
    let mut windows: BTreeMap<(i64, &str), Vec<&StoredDatum>> = BTreeMap::new();
    for datum in data {
        // The span the datapoint is stored as: a read sees it at the granularity it is stored
        // at, not at a finer one the read asks for, so what the range is judged against is
        // that whole span rather than the instant inside it the observation was published at.
        let instant = datum.aggregated_instant();
        let stored_span = datum.aggregated_span();
        if instant >= end || instant + stored_span <= start {
            continue;
        }
        // A period FINER than the span the datapoint is stored as can only be answered with
        // that WHOLE span's aggregate, and that is what such a read is answered with, at the
        // start of the span the datapoint is stored in — at every period a read may ask for,
        // and whether or not the clock has left that span. A read at a granularity the series
        // does not hold is answered at the granularity it does hold rather than with nothing,
        // so no gate on the requested period selects a stored datapoint out of a window.
        if unit.is_some_and(|wanted| datum.unit() != wanted) {
            continue;
        }
        // How old a datapoint is, for the tier that still holds it, is the age of its own
        // time stamp.
        if !retained_at_period(datum.timestamp_secs, period, now) {
            continue;
        }
        // The window the stored span's start falls in, which is where the datapoint is
        // REPORTED: a span that began before the range did is reported at its own start, so
        // the index may reach back past the range's first window. A read at a period FINER
        // than the granularity the datapoint is stored at is answered from it at the start of
        // the span it IS stored in rather than at an instant the series holds no detail for:
        // "Setting this to 1 specifies this metric as a high-resolution metric, so that
        // CloudWatch stores the metric with sub-minute resolution down to one second. Setting
        // this to 60 specifies this metric as regular resolution, which CloudWatch stores at
        // 1-minute resolution." (`MetricDatum$StorageResolution`) — so a sub-minute period
        // over a regular-resolution datapoint buckets it by the minute it is stored in, which
        // is what the alarm evaluator grades such a series on as well
        // ([`crate::state::alarm_evaluation`]'s window of a datapoint's stored instant).
        #[allow(clippy::cast_possible_truncation)]
        let index = ((instant - start) / span).floor() as i64;
        windows.entry((index, datum.unit())).or_default().push(datum);
    }
    // A window is a span of SAMPLES, and every statistic over one is a statistic OF the
    // observations it holds: a window whose datapoints stand for no sample at all defines none
    // of them, so a sum beside a sample count of zero is not a measurement any reader can
    // report and recovering an average from the pair divides by nothing. Such a window is no
    // window of the series, so no reader of this fold answers with a datapoint for it.
    windows.retain(|_window, data| {
        data.iter().map(|datum| datum.sample_count).sum::<f64>() > 0.0
    });
    windows
}

/// Fold one series' datapoints into the `period`-wide windows of `[start, end)`, keyed by the
/// window's index from `start`, as ONE unit's series.
///
/// [`windows_by_unit`] for a reader that answers ONE series per query: a query naming a unit
/// reads that unit's datapoints, and a query naming NONE resolves to a single unit all the
/// same — the alphabetically first unit name the range holds — because a series is identified
/// by its unit and no read returns the sum across two of them. Every rule about what a window
/// holds — the range's ends, the caller's unit filter, the granularity the datapoint is stored
/// at and the retention tier of `period` — is [`windows_by_unit`]'s, so the two readers cannot
/// disagree about what is in range.
///
/// Which unit that is does not depend on the order the data was published in or on the window
/// it is read at, so two reads of one range resolve the same series.
pub fn windows_of<'a>(
    data: &'a [StoredDatum],
    start: f64,
    end: f64,
    period: i32,
    unit: Option<&str>,
    now: f64,
) -> BTreeMap<i64, Vec<&'a StoredDatum>> {
    let by_unit = windows_by_unit(data, start, end, period, unit, now);
    let resolved = unit.map(ToString::to_string).or_else(|| {
        by_unit
            .keys()
            .map(|(_index, unit)| (*unit).to_string())
            .min()
    });
    let mut windows: BTreeMap<i64, Vec<&StoredDatum>> = BTreeMap::new();
    for ((index, held), data) in by_unit {
        if resolved.as_deref() != Some(held) {
            continue;
        }
        windows.entry(index).or_default().extend(data);
    }
    windows
}

/// The instant the `index`th `period`-wide window from `start` begins, which is the time
/// stamp a datapoint folded out of that window carries.
pub fn window_start(start: f64, index: i64, period: f64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let offset = index as f64;
    start + offset * period
}

/// How long "start time less than 15 days ago" lasts, in seconds — the first of the three
/// spans a requested start time is rounded by.
const FIFTEEN_DAYS_SECS: f64 = 15.0 * 24.0 * 60.0 * 60.0;

/// How long "start time between 15 and 63 days ago" lasts, in seconds.
const SIXTY_THREE_DAYS_SECS: f64 = 63.0 * 24.0 * 60.0 * 60.0;

/// The sub-minute `Period` values a request that names one of them rounds its start time to:
/// "If you set Period to 5, 10, 20, or 30, the start time of your request is rounded down to
/// the nearest time that corresponds to even 5-, 10-, 20-, or 30-second divisions of a
/// minute." (`GetMetricDataInput$StartTime`) — four of the five sub-minute periods
/// [`SUB_MINUTE_PERIODS`] admits.
const START_TIME_ROUNDING_PERIODS: [i32; 4] = [5, 10, 20, 30];

/// The start of the first window a read lays over the range a request named: the requested start
/// time rounded DOWN to the boundary its age and its period put it on.
///
/// "CloudWatch rounds the specified time stamp as follows: Start time less than 15 days ago -
/// Round down to the nearest whole minute. […] Start time between 15 and 63 days ago - Round
/// down to the nearest 5-minute clock interval. […] Start time greater than 63 days ago -
/// Round down to the nearest 1-hour clock interval. […] If you set Period to 5, 10, 20, or 30,
/// the start time of your request is rounded down to the nearest time that corresponds to even
/// 5-, 10-, 20-, or 30-second divisions of a minute." (`GetMetricDataInput$StartTime`, in the
/// same words as `GetMetricStatisticsInput$StartTime`)
///
/// That is the WHOLE of the alignment, and the windows a read answers run in `Period`-long steps
/// FROM it: each datapoint aggregates one such window and is stamped with its own start ("The
/// time stamp used for the data point", `Datapoint$Timestamp`), so a stamp need not fall on a
/// multiple of the period measured from the epoch. The model's own example is that grid: a query
/// "at 15:07:17 for the previous 5 minutes of data, using a period of 5 seconds" receives "data
/// timestamped between 15:02:15 and 15:07:15" — stamps one period apart from the rounded start
/// 15:02:15.
///
/// Shared by every read that lays period windows over a range, so the windows of one instant
/// are the same whichever operation reads them.
pub fn rounded_start(requested_start: f64, period: i32, now: f64) -> f64 {
    let interval = if START_TIME_ROUNDING_PERIODS.contains(&period) {
        f64::from(period)
    } else {
        let age = now - requested_start;
        if age < FIFTEEN_DAYS_SECS {
            60.0
        } else if age < SIXTY_THREE_DAYS_SECS {
            5.0 * 60.0
        } else {
            60.0 * 60.0
        }
    };
    (requested_start / interval).floor() * interval
}

/// One series ONE write stored datapoints into: its identity, and the unit each of those
/// datapoints carried.
///
/// What [`ComAmazonawsCloudwatchGraniteserviceversion20100801State::make_alarms_due`] needs to
/// decide whether a write stored anything a given alarm would GRADE — the series alone cannot
/// answer it, because an alarm's `Unit` selects which datapoints of that series it evaluates.
#[derive(Debug, Clone)]
pub struct WrittenSeries {
    /// The series the datapoints were stored into.
    pub key: MetricKey,
    /// The unit each stored datapoint carried, in the order the request listed them — each as
    /// the datapoint is STORED under ([`StoredDatum::unit`]), so a datum whose publisher
    /// declared none names [`UNIT_NONE`] here rather than nothing.
    pub units: Vec<String>,
}

/// A stored metric alarm: the modelled shape `DescribeAlarms` returns, plus the tags
/// `PutMetricAlarm` accepted (no `MetricAlarm` member carries them).
#[derive(Debug, Clone, Default)]
pub struct StoredAlarm {
    /// The alarm as `DescribeAlarms` reports it.
    pub alarm: MetricAlarm,
    /// The tags `PutMetricAlarm` was given for this alarm.
    pub tags: Vec<Tag>,
    /// The `CreationId` of the write that CREATED this alarm, as every read of it reports the
    /// alarm's creation identity ([`alarm_reads::alarm_creation_id`]).
    ///
    /// Stored rather than derived: it names the write that created the alarm, which a later
    /// write that only replaces its configuration keeps.
    pub creation_id: String,
    /// The instant, in epoch seconds, from which this alarm's next evaluation against the
    /// stored metric data is owed
    /// ([`ComAmazonawsCloudwatchGraniteserviceversion20100801State::evaluate_metric_alarms`]).
    ///
    /// "When this operation creates an alarm, the alarm state is immediately set to
    /// INSUFFICIENT_DATA. The alarm is then evaluated and its state is set appropriately."
    /// (`PutMetricAlarm`) — so a write starts a span during which the alarm still reports the
    /// state the write left it in, and the evaluation becomes due at its end. `SetAlarmState`
    /// starts one of the alarm's own evaluation periods instead: the state it forces stands
    /// until the alarm's next evaluation is due
    /// ([`alarm_evaluation::forced_state_span_secs`]), and a datapoint of the series the alarm
    /// watches brings that evaluation forward ([`Self::make_alarms_due`]) — except while a
    /// forced state still stands ([`Self::forced_state_until_secs`]).
    pub evaluation_due_secs: f64,
    /// The instant, in epoch seconds, until which a state `SetAlarmState` forced on this alarm
    /// stands; `0.0` for an alarm whose state no caller has forced.
    ///
    /// A force is a state the caller asked to be visible for its span
    /// ([`alarm_evaluation::forced_state_span_secs`]), so nothing brings the evaluation that
    /// takes it back FORWARD of that instant — not an arriving datapoint of the series the
    /// alarm watches, which would otherwise leave the forced state visible to nobody at all.
    pub forced_state_until_secs: f64,
    /// The instant, in epoch seconds, at which this alarm's WARM-UP window ends; `None` for an
    /// alarm configured with no `WarmUpConfiguration`.
    ///
    /// "Use these settings to delay alarm evaluation after you create or update the alarm […]
    /// During the warm-up period, the alarm stays in `INSUFFICIENT_DATA` and does not perform
    /// alarm actions." (`WarmUpConfiguration`) — so the window is an instant this store holds
    /// rather than a span it sleeps: the evaluation that is due while it stands is WITHHELD, and
    /// the alarm reports the warm-up evaluation state meanwhile
    /// ([`alarm_evaluation::warm_up`]). Stored rather than derived from the configuration's own
    /// time stamp, because a window can also end EARLY, once the series hold enough data to
    /// fill the alarm's evaluation window, and because a later write never brings back one that
    /// has already passed.
    pub warm_up_ends_secs: Option<f64>,
    /// What this alarm's CONTRIBUTORS stood at when its evaluation last graded them, in the
    /// order the query that returns them ranked them; empty for an alarm that is graded on one
    /// series and so has no contributors at all.
    ///
    /// "Represents an individual contributor to a multi-timeseries alarm, containing information
    /// about a specific time series and its contribution to the alarm's state."
    /// (`AlarmContributor`) — an entry of the vector the alarm's query returns
    /// ([`alarm_evaluation::grades_a_vector_of_series`]). Kept rather than recomputed by the
    /// read, because an entry's own transition instant is a fact about when its state last
    /// changed, which only the evaluation that changed it knows.
    pub contributors: Vec<StoredAlarmContributor>,
}

/// One CONTRIBUTOR of a multi-time-series alarm, as the evaluation that graded it left it: the
/// members `DescribeAlarmContributors` reports for one entry of the alarm's query result.
#[derive(Debug, Clone, Default)]
pub struct StoredAlarmContributor {
    /// "The unique identifier for this alarm contributor." (`AlarmContributor$ContributorId`) —
    /// derived from the alarm and the series this entry is
    /// ([`alarm_evaluation::contributor_id`]), so it is stable across reads.
    pub contributor_id: String,
    /// "A map of attributes that describe the contributor, such as metric dimensions and other
    /// identifying characteristics." (`AlarmContributor$ContributorAttributes`) — the labels
    /// that identify this entry among the result's entries.
    pub attributes: std::collections::BTreeMap<String, String>,
    /// The state this entry's own grading put it in, one of the alarm state values.
    pub state_value: String,
    /// "An explanation for the contributor's current state, providing context about why it is in
    /// its current condition." (`AlarmContributor$StateReason`) — the decision record of the
    /// grading of THIS entry.
    pub state_reason: String,
    /// "The timestamp when the contributor last transitioned to its current state."
    /// (`AlarmContributor$StateTransitionedTimestamp`), in epoch seconds.
    pub state_transitioned_secs: f64,
}

/// A stored composite alarm: the modelled shape `DescribeAlarms` returns, plus what the
/// store has to remember about it that no `CompositeAlarm` member carries — its `AlarmRule`
/// as the writer PARSED it, the tags `PutCompositeAlarm` accepted, when its next rule
/// evaluation is owed, and whether its state is currently one `SetAlarmState` forced.
#[derive(Debug, Clone)]
pub struct StoredCompositeAlarm {
    /// The alarm as `DescribeAlarms` reports it.
    pub alarm: CompositeAlarm,
    /// The alarm's `AlarmRule`, parsed once by the write that stored it.
    ///
    /// The rule TEXT is kept on the alarm too, because `DescribeAlarms` reports it, but
    /// nothing re-parses it: neither an evaluation nor a relationship read repeats the
    /// parse, and a stored rule is always one a writer already accepted inside the parser's
    /// bounds.
    pub rule: AlarmRule,
    /// The tags `PutCompositeAlarm` was given for this alarm.
    pub tags: Vec<Tag>,
    /// The alarm NAMES this alarm's rule references, resolved once by the write that stored
    /// it, in the order the rule names them and without repeats.
    ///
    /// Derived from [`Self::rule`] and kept beside it for the same reason the parsed rule is
    /// kept: every evaluation pass and every relationship read needs this list, and walking
    /// the rule again for each of them would make one call's work grow with the rule's size
    /// times the alarms the store holds.
    pub child_names: Vec<String>,
    /// How many nodes this alarm's rule carries, counted once by the write that stored it.
    ///
    /// What one evaluation of this alarm COSTS, which is what the per-call evaluation budget
    /// ([`MAX_COMPOSITE_EVALUATION_NODES`]) is spent in.
    pub rule_nodes: usize,
    /// The instant, in epoch seconds, from which this alarm's rule evaluation is owed.
    ///
    /// "When this operation creates an alarm, the alarm state is immediately set to
    /// INSUFFICIENT_DATA. The alarm is then evaluated and its state is set appropriately."
    /// (`PutCompositeAlarm`) — the state the write leaves is `INSUFFICIENT_DATA` and the
    /// evaluation is owed from the write itself, a composite alarm's state being a value
    /// DERIVED from its children's current states rather than a transition a clock owes.
    pub evaluation_due_secs: f64,
    /// The instant, in epoch seconds, at which the timed suppression period this alarm's
    /// actions are held by ends; `None` when they are held by none.
    ///
    /// Opened by the evaluation that moves this alarm into `ALARM` while its suppressor is not
    /// in that state (the WAIT period) and by the one that sees the suppressor LEAVE `ALARM`
    /// while it was suppressing this alarm's actions (the EXTENSION period), and read by every
    /// later evaluation until it passes ([`composite_suppression`]).
    pub actions_suppressed_until_secs: Option<f64>,
    /// Whether a transition of this alarm had its configured actions WITHHELD by the
    /// suppression and has not had them performed yet.
    ///
    /// "After this time, the composite alarm performs its actions."
    /// (`CompositeAlarm$ActionsSuppressorWaitPeriod`) — the actions a suppressed transition did
    /// not execute are owed once nothing suppresses them any more, so the evaluation that ends
    /// the suppression performs them, and this is what tells it there are any to perform.
    pub actions_withheld: bool,
    /// The states of the alarms this one's rule references, as they stood when
    /// `SetAlarmState` last forced this alarm's state; `None` when the alarm's state is its
    /// own evaluated one.
    ///
    /// "If you use SetAlarmState on a composite alarm, the composite alarm is not guaranteed
    /// to return to its actual state. It returns to its actual state only once any of its
    /// children alarms change state." (`SetAlarmState`) — comparing this snapshot against
    /// the children's current states is what detects that change.
    pub forced_child_states: Option<Vec<(String, Option<String>)>>,
}

/// A stored log alarm: the modelled shape `DescribeAlarms` returns, plus the tags
/// `PutLogAlarm` accepted (no `LogAlarm` member carries them) and what the alarm's own scheduled
/// query has produced for it.
#[derive(Debug, Clone, Default)]
pub struct StoredLogAlarm {
    /// The alarm as `DescribeAlarms` reports it.
    pub alarm: LogAlarm,
    /// The tags `PutLogAlarm` was given for this alarm.
    pub tags: Vec<Tag>,
    /// The instant, in epoch seconds, from which the next execution of this alarm's managed
    /// scheduled query is owed
    /// ([`log_alarm_evaluation::QUERY_EXECUTION_SPAN_SECS`]).
    ///
    /// "When you create a log alarm, the operation creates a service-managed CloudWatch Logs
    /// scheduled query that runs the query string you provide on the schedule you configure."
    /// (`PutLogAlarm`) — so a write starts a span at the end of which that query's first run is
    /// owed, and every run arms the next one. The instant is stored and never slept on.
    pub query_execution_due_secs: f64,
    /// The runs of that query, oldest first: what CloudWatch Logs reports as the managed query's
    /// own trigger history, held here because the alarm's `ScheduledQueryConfiguration` is the
    /// one home of that query.
    pub query_executions: Vec<LogQueryExecution>,
    /// The aggregated values those runs produced, oldest first — the "query results" the alarm's
    /// M-out-of-N evaluation reads.
    pub query_results: Vec<LogQueryResult>,
}

/// A stored alarm history item: the modelled shape `DescribeAlarmHistory` returns, plus the
/// store-wide sequence number it was recorded under.
///
/// The sequence number is the item's STABLE identity. It is what `DescribeAlarmHistory`
/// pages on: it never changes once assigned, so a cursor minted from it keeps naming the
/// same item even after retention has removed older items, which a position in the vector
/// would not. It also breaks a tie between two items recorded in the same instant, so the
/// reporting order is total.
#[derive(Debug, Clone, Default)]
pub struct StoredHistoryItem {
    /// The order this item was recorded in, across every alarm.
    pub sequence: u64,
    /// The item as `DescribeAlarmHistory` reports it.
    pub item: AlarmHistoryItem,
}

/// A stored metric stream: the modelled shape `GetMetricStream` returns, plus the tags
/// `PutMetricStream` accepted (no `GetMetricStreamOutput` member carries them).
#[derive(Debug, Clone, Default)]
pub struct StoredMetricStream {
    /// The stream as `GetMetricStream` reports it.
    pub stream: GetMetricStreamOutput,
    /// The tags `PutMetricStream` was given when this stream was created.
    pub tags: Vec<Tag>,
}

/// A stored dashboard: the `DashboardBody` document `PutDashboard` was given, when that
/// write happened, and the tags the dashboard was created with.
///
/// The body is held verbatim, so `GetDashboard` returns "the data returned within
/// DashboardBody as the template for the new dashboard when you call PutDashboard"
/// (`GetDashboard`) — a document that round-trips character for character, which is what lets
/// a caller copy a dashboard by putting back what it read.
///
/// The dashboard the service HOLDS is that body completed with the top-level members the body
/// left to the service ([`stored_dashboard_document`]), and the size of that document is what a
/// listing reports — so it is counted once, by the write, and kept beside the body.
#[derive(Debug, Clone, Default)]
pub struct StoredDashboard {
    /// The dashboard document, exactly as the write that stored it was given.
    pub body: String,
    /// How many bytes the document this dashboard HOLDS holds — the body above completed with
    /// the top-level members the service defaults ([`stored_dashboard_document`]) — as the write
    /// that stored the dashboard counted them: "The size of the dashboard, in bytes."
    /// (`DashboardEntry$Size`)
    pub document_bytes: usize,
    /// When this dashboard was last written, as epoch seconds: "The time stamp of when the
    /// dashboard was last modified, either by an API call or through the console."
    /// (`DashboardEntry$LastModified`)
    pub last_modified_secs: f64,
    /// The tags the dashboard was created with.
    pub tags: Vec<Tag>,
}

/// The account's vended-metric enrichment configuration, as the start/stop/update operations
/// last stored it and `GetOTelEnrichment` reports it.
///
/// One record per account rather than per Region: every operation describes enrichment as the
/// account's ("the current status of vended metric enrichment for the account",
/// `GetOTelEnrichment`), which is also how the metric store beside it is keyed — a series this
/// store holds belongs to the account, not to the Region whose endpoint published it.
///
/// A store with NO record is an account where enrichment has never been configured, which is
/// not the same as one that has been stopped: both report the stopped status, but only the
/// latter has a configuration that was ever "last stored" to report an `UpdatedAt` for.
#[derive(Debug, Clone, Default)]
pub struct StoredOTelEnrichment {
    /// Whether enrichment is enabled for the account: the `Running` / `Stopped` status
    /// `GetOTelEnrichment` reports.
    pub running: bool,
    /// The include filters stored for the account, empty when "every namespace that Amazon
    /// CloudWatch supports for enrichment is in scope" (`StartOTelEnrichmentInput$IncludeFilters`).
    pub include_filters: Vec<OTelEnrichmentMetricSelector>,
    /// The exclude filters stored for the account, empty when "nothing is excluded"
    /// (`StartOTelEnrichmentInput$ExcludeFilters`).
    pub exclude_filters: Vec<OTelEnrichmentMetricSelector>,
    /// When enrichment started for the account, as epoch seconds, or `None` while it is
    /// stopped: "The date and time that enrichment started for the account. This parameter is
    /// omitted when enrichment is stopped." (`GetOTelEnrichmentOutput$CreatedAt`)
    pub created_at_secs: Option<f64>,
    /// When this configuration was last stored, as epoch seconds: "The date and time that the
    /// enrichment configuration for the account was last stored."
    /// (`GetOTelEnrichmentOutput$UpdatedAt`)
    pub updated_at_secs: f64,
}

/// `Running`, one of the two modelled `OTelEnrichmentStatus` values
/// (`O_TEL_ENRICHMENT_STATUS_VALUES`): "enrichment is enabled"
/// (`GetOTelEnrichmentOutput$Status`).
pub const O_TEL_ENRICHMENT_RUNNING: &str = "Running";

/// `Stopped`, the other modelled `OTelEnrichmentStatus` value
/// (`O_TEL_ENRICHMENT_STATUS_VALUES`): "enrichment is disabled"
/// (`GetOTelEnrichmentOutput$Status`).
pub const O_TEL_ENRICHMENT_STOPPED: &str = "Stopped";

/// The sentence a refusal of an operation that needs the account's enrichment ENABLED carries
/// — the whole fixed text of that refusal, with no variable part: the account is the one the
/// call was signed for, so nothing of the request is stated.
///
/// One sentence for the one condition, which is what the state it reports is: an account whose
/// enrichment was never started and one whose enrichment has been stopped are both accounts
/// with enrichment not enabled, so the guard that refuses a call needing it answers alike
/// either way (`crate::ops::update_o_tel_enrichment`).
pub const O_TEL_ENRICHMENT_NOT_ENABLED: &str = "OTel enrichment is not enabled for this account";

/// The most metric selectors one account's enrichment configuration holds: "A maximum of 100
/// filters is allowed across `IncludeFilters` and `ExcludeFilters` combined."
/// (`OTelEnrichmentMetricSelector`)
///
/// The model bounds each list at 100 on its own, so only the COMBINED bound is left for a
/// handler to enforce.
pub const MAX_O_TEL_ENRICHMENT_FILTERS: usize = 100;

/// Why this pair of enrichment filter lists cannot be stored, or `None` when it can.
///
/// Shared by the two operations that accept the pair (`StartOTelEnrichment` and
/// `UpdateOTelEnrichment`), so one rule is enforced in one place.
pub fn o_tel_enrichment_filters_error(
    include_filters: Option<&[OTelEnrichmentMetricSelector]>,
    exclude_filters: Option<&[OTelEnrichmentMetricSelector]>,
) -> Option<String> {
    let combined = include_filters.map_or(0, <[OTelEnrichmentMetricSelector]>::len)
        + exclude_filters.map_or(0, <[OTelEnrichmentMetricSelector]>::len);
    if combined > MAX_O_TEL_ENRICHMENT_FILTERS {
        return Some(format!(
            "A maximum of {MAX_O_TEL_ENRICHMENT_FILTERS} filters is allowed across \
             IncludeFilters and ExcludeFilters combined"
        ));
    }
    None
}

/// The stored filter list as the modelled member reports it: `None` for an empty list, which
/// every enrichment response documents as "omitted" rather than empty — an omitted
/// `IncludeFilters` means every supported namespace is in scope, and an omitted
/// `ExcludeFilters` means nothing is excluded.
pub fn o_tel_enrichment_filters(
    filters: &[OTelEnrichmentMetricSelector],
) -> Option<Vec<OTelEnrichmentMetricSelector>> {
    (!filters.is_empty()).then(|| filters.to_vec())
}

/// A stored anomaly detection model: the modelled shape `DescribeAnomalyDetectors` reports,
/// and when the training that creating it started comes due.
///
/// Held as the modelled [`AnomalyDetector`] itself rather than a parallel record, so every
/// member `PutAnomalyDetector` accepts round-trips through `DescribeAnomalyDetectors` without
/// a field-by-field copy that can silently drop one — the same way an alarm is held. The record
/// is created and projected for a read in one place
/// ([`anomaly_detector_reads`]).
#[derive(Debug, Clone, Default)]
pub struct StoredAnomalyDetector {
    /// The detector as `DescribeAnomalyDetectors` reports it.
    pub detector: AnomalyDetector,
    /// When this detector's training is owed to have finished, as epoch seconds. Until that
    /// instant the model is still being trained, which is the `PENDING_TRAINING` its
    /// `StateValue` carries.
    pub trained_due_secs: f64,
}

/// `PENDING_TRAINING`, one of the three modelled `AnomalyDetectorStateValue` values
/// ([`crate::ops::types::ANOMALY_DETECTOR_STATE_VALUE_VALUES`]): the state a model is in while
/// it is still being trained, which is what a freshly written detector reports.
pub const ANOMALY_DETECTOR_PENDING_TRAINING: &str = "PENDING_TRAINING";

/// `TRAINED`: the model has been trained on the metric's data, so a band drawn from it says
/// what that metric's values are expected to be.
pub const ANOMALY_DETECTOR_TRAINED: &str = "TRAINED";

/// `TRAINED_INSUFFICIENT_DATA`: training has finished, but the metric the detector watches has
/// published nothing for the model to learn from.
pub const ANOMALY_DETECTOR_TRAINED_INSUFFICIENT_DATA: &str = "TRAINED_INSUFFICIENT_DATA";

/// `SINGLE_METRIC`, one of the two modelled `AnomalyDetectorType` values
/// ([`crate::ops::types::ANOMALY_DETECTOR_TYPE_VALUES`]): a detector over one metric and
/// statistic.
pub const ANOMALY_DETECTOR_TYPE_SINGLE_METRIC: &str = "SINGLE_METRIC";

/// `METRIC_MATH`, the other modelled `AnomalyDetectorType` value: a detector over the single
/// time series a metric math expression returns.
pub const ANOMALY_DETECTOR_TYPE_METRIC_MATH: &str = "METRIC_MATH";

/// How long after the write that stored an anomaly detector its training is owed to have
/// finished.
///
/// A model is created "pending training" and only then reports a trained state, so the
/// trained state is not due at the instant of the write: a caller reading straight after the
/// write still sees the training it started. CloudWatch publishes no duration for real
/// training (it reads hours of the metric's history), so this span is the emulator's own
/// choice inside the framework's 250-750 ms window for a transition the clock owes, and it is
/// never slept on — the due instant is stored and the transition is materialised by the first
/// call at or after it ([`ComAmazonawsCloudwatchGraniteserviceversion20100801State::settle_anomaly_detector_training`]).
pub const TRAINING_DELAY_SECS: f64 = 0.5;

/// How far back the history an anomaly detection model is trained on reaches.
///
/// A model is trained on the metric's own past — "You can use the model to display a band of
/// expected normal values when the metric is graphed." (`PutAnomalyDetector`) — and neither the
/// model nor the operation publishes how much of that past it reads, so the span is the
/// emulator's own bounded choice: the whole of the tier a one-minute read still reaches
/// ([`retained_at_period`]), so the history a model trains on is every datapoint the store can
/// still report at that granularity and the walk it costs stays bounded by the series itself.
pub const ANOMALY_TRAINING_SPAN_SECS: f64 = FIFTEEN_DAYS_SECS;

/// The granularity the history a model is trained on is folded at: one minute, the finest
/// granularity a datapoint stays readable at over the whole training span
/// ([`retained_at_period`]).
pub const ANOMALY_TRAINING_PERIOD_SECS: i32 = 60;

/// The largest number of anomaly detection models this in-memory store holds.
///
/// A capacity bound, not an AWS quota: the detector records live in this process's memory, so
/// their number has to be finite. `PutAnomalyDetector` answers its modelled
/// `LimitExceededException` ("The operation exceeded one or more limits.") rather than growing
/// without limit once it is reached; updating a detector that already exists adds none, so it
/// is unaffected.
pub const MAX_ANOMALY_DETECTORS: usize = 10_000;

/// The most excluded time ranges one model's training configuration carries: "You can specify
/// as many as 10 time ranges." (`PutAnomalyDetectorInput$Configuration`)
pub const MAX_EXCLUDED_TIME_RANGES: usize = 10;

/// The deprecated flat single-metric members a detector request may carry instead of its
/// `SingleMetricAnomalyDetector` structure ("Use SingleMetricAnomalyDetector.",
/// `PutAnomalyDetectorInput$Namespace`), so the two writers that accept both spellings read
/// one rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlatSingleMetric<'a> {
    /// The request's `Namespace`.
    pub namespace: Option<&'a str>,
    /// The request's `MetricName`.
    pub metric_name: Option<&'a str>,
    /// The request's `Dimensions`.
    pub dimensions: Option<&'a [Dimension]>,
    /// The request's `Stat`.
    pub stat: Option<&'a str>,
}

impl FlatSingleMetric<'_> {
    /// The flat members this request carries, named as the model names them.
    fn named(&self) -> Vec<&'static str> {
        let mut named = Vec::new();
        if self.dimensions.is_some() {
            named.push("Dimensions");
        }
        if self.metric_name.is_some() {
            named.push("MetricName");
        }
        if self.namespace.is_some() {
            named.push("Namespace");
        }
        if self.stat.is_some() {
            named.push("Stat");
        }
        named
    }

    /// The flat members as the `SingleMetricAnomalyDetector` they are the deprecated spelling
    /// of, so one stored shape serves either spelling.
    fn as_structure(&self) -> SingleMetricAnomalyDetector {
        SingleMetricAnomalyDetector {
            account_id: None,
            namespace: self.namespace.map(str::to_string),
            metric_name: self.metric_name.map(str::to_string),
            dimensions: self.dimensions.map(<[Dimension]>::to_vec),
            stat: self.stat.map(str::to_string),
        }
    }
}

/// Which of the two forms of anomaly detector a request named, normalised: the deprecated flat
/// members and the `SingleMetricAnomalyDetector` structure are the same detector, so they
/// arrive here as one.
#[derive(Debug, Clone)]
pub enum AnomalyDetectorForm {
    /// A detector over one metric and statistic.
    SingleMetric(SingleMetricAnomalyDetector),
    /// A detector over the time series a metric math expression returns.
    MetricMath(MetricMathAnomalyDetector),
}

impl AnomalyDetectorForm {
    /// This form's modelled `AnomalyDetectorType`, which is what
    /// `DescribeAnomalyDetectors$AnomalyDetectorTypes` filters on.
    pub fn detector_type(&self) -> &'static str {
        match self {
            Self::SingleMetric(_) => ANOMALY_DETECTOR_TYPE_SINGLE_METRIC,
            Self::MetricMath(_) => ANOMALY_DETECTOR_TYPE_METRIC_MATH,
        }
    }

    /// WHICH model this form names: the identity of the thing it watches, under which this store
    /// keys the models it holds.
    ///
    /// A detector is identified by WHAT it watches — the metric, its dimensions and the
    /// statistic for a single-metric detector, and the queries for a metric-math one — so a
    /// second write naming the same thing updates that model rather than creating a second
    /// one, which is what lets `PutAnomalyDetector` report "the anomaly detector that you
    /// created or updated" and lets a delete that names a metric find what a put created. The
    /// training configuration and the metric characteristics are NOT part of the identity:
    /// they are properties of the model rather than of the series it is trained on.
    ///
    /// This is the store's own key, NOT the identifier a read reports: that one is minted for
    /// the model by the write that created it
    /// ([`super::anomaly_detector_reads::minted_anomaly_detector_id`]), so a model deleted and
    /// created again for the same metric is a different model under the same key.
    ///
    /// The key is a digest of that identity in hex, so one bounded key serves whatever a metric,
    /// a dimension or an expression is spelled with.
    pub fn detector_key(&self) -> String {
        ::hex::encode(<::sha2::Sha256 as ::sha2::Digest>::digest(
            self.identity().as_bytes(),
        ))
    }

    /// What this form watches, rendered canonically: the dimension set is normalised, so the
    /// same metric named with its dimensions in another order is the same detector, and the
    /// account is resolved — "If you omit this parameter, the current account is used."
    /// (`SingleMetricAnomalyDetector$AccountId`) — so a form that names this account's own id is
    /// the same detector as one that names no account at all, which is what lets a described
    /// model be fed straight back into a write.
    fn identity(&self) -> String {
        let mut document = Map::new();
        document.insert(
            "type".to_string(),
            Value::from(self.detector_type().to_string()),
        );
        match self {
            Self::SingleMetric(single) => {
                document.insert(
                    "accountId".to_string(),
                    Value::from(detector_account_id(single.account_id.as_deref())),
                );
                insert_member(&mut document, "namespace", json_text(&single.namespace));
                insert_member(&mut document, "metricName", json_text(&single.metric_name));
                document.insert(
                    "dimensions".to_string(),
                    dimensions_document(
                        &dimension_list(&dimension_set(single.dimensions.as_deref())),
                        AlarmDocument::Configuration,
                    ),
                );
                insert_member(&mut document, "stat", json_text(&single.stat));
            }
            Self::MetricMath(math) => {
                document.insert(
                    "metricDataQueries".to_string(),
                    Value::Array(
                        math.metric_data_queries
                            .iter()
                            .flatten()
                            .map(|query| {
                                metric_query_document(query, AlarmDocument::Configuration)
                            })
                            .collect(),
                    ),
                );
            }
        }
        Value::Object(document).to_string()
    }

    /// The metric and statistic a single-metric detector watches, or `None` for a metric-math
    /// one, which watches an expression instead.
    pub fn single_metric(&self) -> Option<&SingleMetricAnomalyDetector> {
        match self {
            Self::SingleMetric(single) => Some(single),
            Self::MetricMath(_) => None,
        }
    }

    /// The single-metric form of the metric a series was retrieved for, so the model created
    /// for that metric is found under the identity its write was keyed by.
    pub fn of_series_metric(metric: &metric_math::SeriesMetric) -> Self {
        Self::SingleMetric(SingleMetricAnomalyDetector {
            // A series this store holds belongs to the account, so it is never one a
            // cross-account detector named another account for.
            account_id: None,
            namespace: Some(metric.namespace.clone()),
            metric_name: Some(metric.metric_name.clone()),
            dimensions: Some(dimension_list(&metric.dimensions)),
            stat: Some(metric.stat.clone()),
        })
    }
}

/// Why a request does not name exactly one anomaly detector.
#[derive(Debug, Clone)]
pub enum AnomalyDetectorFormError {
    /// Parameters that cannot be used together, reported as the parameter-combination fault
    /// both detector writers model.
    Combination(String),
    /// A parameter the detector cannot be identified without is missing, reported as the
    /// missing-parameter fault both detector writers model.
    ///
    /// It carries no sentence: what a caller is told about a request that named no detector is
    /// the OPERATION's — a write states that its input is short of a required parameter
    /// ([`NO_DETECTOR_NAMED`]), while the delete states which identifications would have named
    /// the model to remove ([`NO_DETECTOR_TO_DELETE`]) — so each writes its own, and the rule
    /// that FINDS the condition is shared.
    Missing,
}

/// How a WRITE of an anomaly detection model states that the request named no model at all.
///
/// A write builds the model from the metric or the queries the request carries, so a request
/// carrying neither is short of a parameter the operation cannot proceed without, which is the
/// service-wide sentence for that ([`INPUT_MISSING_REQUIRED_PARAMETER`]) — it names no member,
/// because any of the accepted identifications would have satisfied it.
pub const NO_DETECTOR_NAMED: &str = INPUT_MISSING_REQUIRED_PARAMETER;

/// How CloudWatch states that a request is short of a parameter the operation cannot proceed
/// without: wholly fixed text, naming neither the member nor the operation.
///
/// The sentence the missing-parameter fault carries where the operation states nothing more
/// specific about the member it was not given — the Contributor Insights rule operations are
/// the ones that do, in their coded per-member form ([`missing_parameter_message`]).
pub const INPUT_MISSING_REQUIRED_PARAMETER: &str = "Input missing required parameter.";

/// How the DELETE states it: the two ways a request may identify the model to remove.
///
/// The delete acts on a model that already exists, so what it is short of is an
/// IDENTIFICATION — "If you specify this parameter, you do not need to specify a metric to
/// identify the detector." (`DeleteAnomalyDetectorInput$AnomalyDetectorId`) — and the sentence
/// names both ways of giving one and what it is needed for.
pub const NO_DETECTOR_TO_DELETE: &str = "Either an AnomalyDetectorId or a metric definition \
     must be provided to identify the anomaly detector to delete.";

/// Which detector a request names, or why it names none.
///
/// Shared by `PutAnomalyDetector` and `DeleteAnomalyDetector`: both accept the same three
/// spellings — the `SingleMetricAnomalyDetector` structure, the `MetricMathAnomalyDetector`
/// structure, and the deprecated flat metric members — under the same rule, so neither can
/// accept a combination the other refuses.
pub fn anomaly_detector_form(
    single: Option<&SingleMetricAnomalyDetector>,
    math: Option<&MetricMathAnomalyDetector>,
    flat: FlatSingleMetric<'_>,
) -> Result<AnomalyDetectorForm, AnomalyDetectorFormError> {
    let mut found: Vec<&str> = Vec::new();
    if !flat.named().is_empty() {
        found.push(FLAT_METRIC_FORM);
    }
    if single.is_some() {
        found.push(SINGLE_METRIC_FORM);
    }
    if math.is_some() {
        found.push(METRIC_MATH_FORM);
    }
    match (found.len(), single, math) {
        (0, _, _) => Err(AnomalyDetectorFormError::Missing),
        (1, Some(single), _) => Ok(AnomalyDetectorForm::SingleMetric(single.clone())),
        (1, _, Some(math)) => Ok(AnomalyDetectorForm::MetricMath(math.clone())),
        // The deprecated spelling of a single-metric detector: the flat members are the
        // structure's, so they are read as that structure from here on.
        (1, None, None) => Ok(AnomalyDetectorForm::SingleMetric(flat.as_structure())),
        _ => Err(AnomalyDetectorFormError::Combination(
            one_detector_form_message(&found),
        )),
    }
}

/// The deprecated flat metric members, as a refusal naming the forms a request mixed names
/// them.
pub const FLAT_METRIC_FORM: &str = "single metric attributes";

/// The `SingleMetricAnomalyDetector` structure, as such a refusal names it.
pub const SINGLE_METRIC_FORM: &str = "SingleMetricAnomalyDetector";

/// The `MetricMathAnomalyDetector` structure, as such a refusal names it.
pub const METRIC_MATH_FORM: &str = "MetricMathAnomalyDetector";

/// `AnomalyDetectorId`, as such a refusal names it.
pub const DETECTOR_ID_FORM: &str = "AnomalyDetectorId";

/// CloudWatch's wording for a request that names a detector more than one way: the three forms
/// one of which may be set, and then the ones the request was found carrying.
///
/// The forms it was found carrying are listed in ONE fixed order ([`in_one_order`]), not in the
/// order the request named them: the sentence reports WHICH forms clashed, and two requests
/// that mix the same forms describe the same clash, so neither the order the members arrived in
/// nor the order a handler happened to test them in may show through.
pub fn one_detector_form_message(found: &[&str]) -> String {
    format!(
        "Either {FLAT_METRIC_FORM}, {SINGLE_METRIC_FORM} or {METRIC_MATH_FORM} can be set, \
         found {}.",
        in_one_order(found).join(", ")
    )
}

/// CloudWatch's wording for a request that names the model to DELETE more than one way: the
/// four identifications one of which may be set — the identifier that names a model on its own
/// among them — and then the ones the request was found carrying.
///
/// Worded here beside the three-form sentence, so the two sentences the service words for one
/// clash cannot list the forms two ways ([`THE_ORDER_FORMS_ARE_LISTED_IN`]).
pub fn one_detector_identification_message(found: &[&str]) -> String {
    format!(
        "Either {DETECTOR_ID_FORM}, {FLAT_METRIC_FORM}, {SINGLE_METRIC_FORM} or \
         {METRIC_MATH_FORM} can be set, found {}.",
        in_one_order(found).join(", ")
    )
}

/// `forms` in the one order such a sentence lists them in, whichever order the request named
/// them in and whichever operation refused it ([`THE_ORDER_FORMS_ARE_LISTED_IN`]).
///
/// A form the order does not name keeps the position it arrived at, after the ones it does, so
/// a form added to the rule later is still reported.
#[must_use]
pub fn in_one_order<'a>(forms: &[&'a str]) -> Vec<&'a str> {
    let mut ordered = forms.to_vec();
    ordered.sort_by_key(|form| {
        THE_ORDER_FORMS_ARE_LISTED_IN
            .iter()
            .position(|listed| listed == form)
            .unwrap_or(THE_ORDER_FORMS_ARE_LISTED_IN.len())
    });
    ordered
}

/// The order a refusal lists the forms a request was found carrying in: a property of the
/// SERVICE rather than of the request, so a clash of the same forms reads the same sentence
/// whichever operation refused it, whichever order the members arrived in and whichever order a
/// handler tested them in.
///
/// MEASURED, from the two refusals this service's wording is known for: a request carrying the
/// deprecated flat attributes beside the single-metric structure is told it was found carrying
/// "single metric attributes, SingleMetricAnomalyDetector", and one carrying both structures
/// "MetricMathAnomalyDetector, SingleMetricAnomalyDetector" — so the structure the deprecated
/// attributes are superseded by (`@deprecated` "Use SingleMetricAnomalyDetector." on
/// `Namespace`, `MetricName`, `Dimensions` and `Stat`) is listed LAST, after both of the other
/// two. Their order relative to each other is the one this service has always worded, which
/// neither refusal contradicts. The identifier that names a model on its own comes first, where
/// the one operation accepting it lists it first.
const THE_ORDER_FORMS_ARE_LISTED_IN: [&str; 4] = [
    DETECTOR_ID_FORM,
    METRIC_MATH_FORM,
    FLAT_METRIC_FORM,
    SINGLE_METRIC_FORM,
];

/// Why the detector `form` names cannot be identified, or `None` when it can.
///
/// A single-metric detector is the metric AND the statistic — "The statistic to use for the
/// metric and the anomaly detection model." (`PutAnomalyDetectorInput$Stat`) — so a form
/// missing any of the three names no model to create or to find. A metric-math detector is
/// identified by its queries, which the writers check separately.
pub fn anomaly_detector_form_missing(form: &AnomalyDetectorForm) -> Option<String> {
    let single = form.single_metric()?;
    for (member, value) in [
        ("Namespace", &single.namespace),
        ("MetricName", &single.metric_name),
        ("Stat", &single.stat),
    ] {
        if value.as_deref().unwrap_or_default().is_empty() {
            return Some(format!("The parameter {member} must be specified."));
        }
    }
    None
}

/// What the model `stored` trained says the values of `points` are expected to be, or `None`
/// when it says nothing about them yet.
///
/// The band `ANOMALY_DETECTION_BAND` draws is the model's: "You can use the model to display a
/// band of expected normal values when the metric is graphed." (`PutAnomalyDetector`) — so what
/// is normal is what the series' OWN history has been, and the band's width is counted in the
/// deviation of that history, which is what makes a wider band tolerate more. The model is
/// therefore the mean of the values it was trained on and how far they spread from it, and the
/// band reaches the requested number of those spreads either side of the mean.
///
/// `history` is what the model was TRAINED on and `points` are the instants the band is
/// reported at: the two are separate because a model is trained on the metric's past — "the
/// model ... is based on the metric's historical data" — and not on the span a caller happens
/// to read, so the band a graph shows over one window and the band an alarm compares one period
/// against are the same numbers.
///
/// It says nothing in two cases: while the model is still being trained (the trained state is
/// owed at `now_secs`, so a caller reading before then sees the training its write started),
/// and when the training was left with no value at all — a model trained on nothing has no
/// expectation to report, which is the insufficient-data state it carries.
///
/// "An array of time ranges to exclude from use when the anomaly detection model is trained.
/// Use this to make sure that events that could cause unusual values for the metric ... are not
/// used when CloudWatch trains the model." (`AnomalyDetectorConfiguration$ExcludedTimeRanges`)
/// — so a point inside an excluded range is left out of the training while still being a point
/// the band is reported at.
pub fn anomaly_model_of(
    stored: &StoredAnomalyDetector,
    history: &[(f64, f64)],
    points: &[(f64, f64)],
    now_secs: f64,
) -> Option<metric_math::AnomalyModel> {
    if stored.trained_due_secs > now_secs {
        return None;
    }
    let excluded: Vec<(f64, f64)> = stored
        .detector
        .configuration
        .iter()
        .flat_map(|configuration| configuration.excluded_time_ranges.iter().flatten())
        .map(|range| {
            (
                from_timestamp(&range.start_time),
                from_timestamp(&range.end_time),
            )
        })
        .collect();
    let trained: Vec<f64> = history
        .iter()
        .filter(|(at, _)| {
            !excluded
                .iter()
                .any(|(start, end)| *at >= *start && *at < *end)
        })
        .map(|(_, value)| *value)
        .collect();
    if trained.is_empty() {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let count = trained.len() as f64;
    let expected = trained.iter().sum::<f64>() / count;
    let deviation = (trained
        .iter()
        .map(|value| (value - expected) * (value - expected))
        .sum::<f64>()
        / count)
        .sqrt();
    Some(metric_math::AnomalyModel {
        expected: points.iter().map(|(at, _)| (*at, expected)).collect(),
        deviation: vec![deviation; points.len()],
    })
}

/// Per-service state for com-amazonaws-cloudwatch-graniteserviceversion20100801. A handler reaches it through [`service_state`].
#[derive(Debug, Default)]
pub struct ComAmazonawsCloudwatchGraniteserviceversion20100801State {
    /// Every time series any `PutMetricData` call has created, with its datapoints in
    /// ingest order.
    pub metrics: HashMap<MetricKey, Vec<StoredDatum>>,
    /// Metric alarms by the Region they live in and their name ([`AlarmKey`]).
    pub alarms: HashMap<AlarmKey, StoredAlarm>,
    /// Composite alarms by the Region they live in and their name ([`AlarmKey`]).
    pub composite_alarms: HashMap<AlarmKey, StoredCompositeAlarm>,
    /// Log alarms by the Region they live in and their name ([`AlarmKey`]).
    pub log_alarms: HashMap<AlarmKey, StoredLogAlarm>,
    /// Alarm history by the Region and name of the alarm it is about ([`AlarmKey`]), in
    /// append order.
    pub alarm_history: HashMap<AlarmKey, Vec<StoredHistoryItem>>,
    /// The sequence number the next recorded history item takes.
    pub next_history_sequence: u64,
    /// Metric streams by the Region they live in and their name ([`MetricStreamKey`]).
    pub metric_streams: HashMap<MetricStreamKey, StoredMetricStream>,
    /// Alarm mute rules by the Region they live in and their name ([`AlarmMuteRuleKey`]),
    /// written by `PutAlarmMuteRule` and read back by `GetAlarmMuteRule`.
    pub alarm_mute_rules: HashMap<AlarmMuteRuleKey, StoredAlarmMuteRule>,
    /// Contributor Insights rules by rule name.
    pub insight_rules: HashMap<String, StoredInsightRule>,
    /// The managed Contributor Insights rule templates THIS ACCOUNT publishes, beside the ones
    /// the service itself publishes (`insight_rule_records`'s own catalog).
    ///
    /// The catalog is the SERVICE's side of `ManagedRule$TemplateName` ("as returned by
    /// `ListManagedInsightRules`"): a caller names a template, it never adds one. This half
    /// starts EMPTY and a template enters it through
    /// [`Self::publish_managed_rule_template`], for the vendor and resource type it collects
    /// data for, when a service this emulator serves publishes one — so a
    /// `PutManagedInsightRules` entry naming a resource kind neither half publishes a template
    /// of that name for is reported back among the rules that could not be enabled.
    pub managed_rule_templates: Vec<ManagedRuleTemplate>,
    /// Anomaly detection models by the identity of what they watch
    /// ([`AnomalyDetectorForm::detector_key`]) — the metric and statistic (or the queries) a
    /// model was created for — so a second write for the same thing updates that model rather
    /// than adding a second one. The identifier a read reports is the model's own, minted for it
    /// by the write that created it ([`minted_anomaly_detector_id`]).
    pub anomaly_detectors: HashMap<String, StoredAnomalyDetector>,
    /// Dashboards by dashboard name.
    ///
    /// Not keyed by Region: "All dashboards in your account are global, not region-specific."
    /// (`PutDashboard`), so a dashboard written through one Region's endpoint is the same
    /// dashboard every other Region's endpoint reads.
    pub dashboards: HashMap<String, StoredDashboard>,
    /// The action notifications the alarm state transitions this store has materialised owe
    /// but nothing has delivered yet, oldest first. Bounded by
    /// [`alarm_evaluation::MAX_PENDING_NOTIFICATIONS`]; drained by
    /// [`alarm_actions::settle_alarms`], which is what delivers them.
    pub pending_notifications: VecDeque<alarm_actions::AlarmNotification>,
    /// The scaling-policy invocations the alarm actions this store has executed owe but the
    /// service owning each policy has not taken yet, oldest first. Bounded by
    /// [`alarm_actions::scaling_policy_actions::MAX_PENDING_SCALING_POLICY_INVOCATIONS`];
    /// drained by
    /// [`alarm_actions::scaling_policy_actions::take_invocations`], which is how the scaling
    /// service that owns a policy receives the transition that fired it.
    pub pending_scaling_policy_invocations:
        VecDeque<alarm_actions::scaling_policy_actions::ScalingPolicyInvocation>,
    /// The configuration changes the alarm writes this store has made owe but nothing has
    /// published yet, oldest first. Bounded by
    /// [`alarm_configuration_events::MAX_PENDING_CONFIGURATION_CHANGES`]; drained by
    /// [`alarm_actions::settle_alarms`], which is what publishes them.
    pub pending_configuration_changes:
        VecDeque<alarm_configuration_events::AlarmConfigurationChange>,
    /// The `detail.state` document the last state-change event each alarm published reported,
    /// by the alarm's Region and name ([`AlarmKey`]) — what the NEXT state change of that alarm
    /// reports as the state it moved out of
    /// ([`alarm_actions::state_change_events::AlarmStateChange::reports_previous_state`]).
    ///
    /// One entry per alarm that has ever moved, dropped with the alarm itself: an alarm written
    /// again under a name that was deleted is a new alarm, whose first transition moves it out
    /// of the state that write left rather than out of a state the alarm before it published.
    pub published_alarm_states: HashMap<AlarmKey, Value>,
    /// The in-process task that waits for this store's due alarm evaluations and delivers
    /// what the transitions they materialise owe ([`alarm_actions::drive_alarm_clock`]), when
    /// one is running.
    pub alarm_clock: Option<::tokio::task::JoinHandle<()>>,
    /// Whether an alarm clock is running for this store: the CLAIM, so at most one runs.
    pub alarm_clock_running: bool,
    /// Which claim on the alarm clock is current, so a clock that stands down releases only
    /// its own.
    pub alarm_clock_generation: u64,
    /// Which claim the task in [`Self::alarm_clock`] belongs to.
    ///
    /// A starter takes the claim and installs its task a moment later, so between those two
    /// steps the stored task is the PREVIOUS clock's — which may already have ended — while the
    /// clock holding the claim is alive. This is what tells the two apart, so that a task's
    /// having ended is read as a statement about the clock that holds the claim only when the
    /// task really is that clock's ([`alarm_actions::drive_alarm_clock`]).
    pub alarm_clock_handle_generation: u64,
    /// The account's vended-metric enrichment configuration, once any of the enrichment
    /// operations has stored one.
    pub otel_enrichment: Option<StoredOTelEnrichment>,
    /// The customer managed KMS key associated with a Region's default dataset, by Region.
    ///
    /// There is no dataset record to create: "The default dataset is implicit for every
    /// account in every Region" (`GetDataset`), so a Region's dataset exists whether or not
    /// this map holds an entry for it, and the only thing a dataset carries is the key
    /// association `AssociateDatasetKmsKey` writes and `DisassociateDatasetKmsKey` removes.
    /// An absent entry is therefore not an absent dataset: it is a dataset encrypted with an
    /// Amazon Web Services owned key, which is why `GetDataset` then omits `KmsKeyArn`.
    pub dataset_kms_keys: HashMap<String, String>,
    /// The resource metrics configurations this store holds, by the ARN of the resource each
    /// one applies to.
    ///
    /// Keyed by that ARN because "Each Amazon Web Services resource can have only one resource
    /// metrics configuration" (`smithy_query(query="shape",shape="ResourceMetricsConfiguration")`),
    /// and the ARN carries the partition, Region and account the resource lives in — so no
    /// second key is needed to tell two Regions' resources apart. Stored as the modelled
    /// [`ResourceMetricsConfiguration`] shape itself, so every member a writer accepts
    /// round-trips through `GetResourceMetricsConfiguration` without a field-by-field copy
    /// ([`resource_metrics_configurations`]).
    pub resource_metrics_configurations: HashMap<String, ResourceMetricsConfiguration>,
}

/// This service's store in the shared engine: call it with a handler's `&*self.engine`.
///
/// Answer `None` with a modelled server error, never with a fresh engine.
pub fn service_state<Eng: Send + Sync + 'static>(
    engine: &Eng,
) -> Option<::engine::ServiceState<ComAmazonawsCloudwatchGraniteserviceversion20100801State>> {
    (engine as &dyn ::std::any::Any)
        .downcast_ref::<::engine::InMemoryEngine>()
        .map(::engine::InMemoryEngine::state::<ComAmazonawsCloudwatchGraniteserviceversion20100801State>)
}

/// Wall-clock now, as epoch seconds — the one clock the handlers read.
pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64())
}

/// Epoch seconds as the modelled timestamp type, held to the MILLISECOND.
///
/// One instant is reported two ways: as the modelled timestamp member (which this protocol
/// puts on the wire as epoch seconds) and, inside a notification document or an explanation, as
/// the text the timestamp type renders. The rendering carries a fixed number of fractional
/// digits while the number carries the whole fraction, so an instant with a finer fraction than
/// the rendering keeps would read as two different instants depending on which member a client
/// looked at. Holding the instant to the millisecond — finer than anything CloudWatch reports
/// about an alarm, and exactly representable in both forms — makes the two readings agree.
///
/// An instant too large for the millisecond form keeps the whole seconds it has rather than
/// being clamped: it is outside any instant this emulator mints.
pub fn to_timestamp(secs: f64) -> ::aws_smithy_types::DateTime {
    /// The largest number of milliseconds the modelled timestamp's integer form holds.
    const MAX_MILLIS: f64 = 9.0e15;

    let millis = (secs * 1_000.0).round();
    if millis.is_finite() && millis.abs() < MAX_MILLIS {
        #[allow(clippy::cast_possible_truncation)]
        return ::aws_smithy_types::DateTime::from_millis(millis as i64);
    }
    ::aws_smithy_types::DateTime::from_secs_f64(secs)
}

/// A modelled timestamp as epoch seconds.
pub fn from_timestamp(stamp: &::aws_smithy_types::DateTime) -> f64 {
    stamp.as_secs_f64()
}

/// `secs` as the instant a human-readable explanation names it, or `None` for an instant the
/// timestamp type cannot render.
///
/// The rendering is the modelled timestamp type's own
/// ([`::aws_smithy_types::date_time::Format::DateTime`], RFC 3339), so an instant a document
/// reports and one a sentence names are the same text, and no second date implementation
/// lives here.
pub fn rfc3339(secs: f64) -> Option<String> {
    to_timestamp(secs)
        .fmt(::aws_smithy_types::date_time::Format::DateTime)
        .ok()
}

/// `secs` as the instant one of this service's JSON DOCUMENTS writes it, or `None` for an
/// instant the timestamp type cannot render.
///
/// Every instant CloudWatch stamps INSIDE one of the JSON documents it reports — an alarm's
/// `StateReasonData` and the `HistoryData` that records it, and the notification document an
/// action carries — is written with a three-digit millisecond field and a NUMERIC UTC offset
/// (`2026-09-22T23:06:00.000+0000`), which is what lets a consumer parse it with one
/// `yyyy-MM-dd'T'HH:mm:ss.SSSZ` pattern. The fixed parts of the form are the `-`/`T`/`:`
/// separators, the `.` before the milliseconds and the trailing offset; the variable part is
/// the instant itself. An instant written with a `Z` suffix, or with no fractional field, is
/// NOT that form: a client parsing a document with that pattern fails on it instead of
/// recovering the moment the document is about.
///
/// The calendar fields come from the modelled timestamp type's own rendering ([`rfc3339`]) and
/// are only re-shaped here, so no second date implementation lives in this crate and an instant
/// a document names is the instant the modelled member beside it reports.
pub fn document_instant(secs: f64) -> Option<String> {
    /// How many fractional digits the form carries: milliseconds, written whether or not the
    /// instant has a fraction.
    const FRACTION_DIGITS: usize = 3;
    /// The numeric offset the form ends with — every instant this service reports is UTC.
    const UTC_OFFSET: &str = "+0000";

    let rendered = rfc3339(secs)?;
    // The modelled rendering writes the zone as `Z` and carries only as many fractional digits
    // as the instant needs, so the zone is replaced and the fraction padded (or cut) to the
    // fixed width of this form.
    let instant = rendered.strip_suffix('Z').unwrap_or(rendered.as_str());
    let (whole, fraction) = instant.split_once('.').unwrap_or((instant, ""));
    let millis: String = fraction
        .chars()
        .chain(::std::iter::repeat_n('0', FRACTION_DIGITS))
        .take(FRACTION_DIGITS)
        .collect();
    Some(format!("{whole}.{millis}{UTC_OFFSET}"))
}

/// Normalise a request's dimension list into the key form: later entries for one name win,
/// and the order the request used is discarded.
pub fn dimension_set(dimensions: Option<&[Dimension]>) -> DimensionSet {
    dimensions
        .into_iter()
        .flatten()
        .map(|dimension| (dimension.name.clone(), dimension.value.clone()))
        .collect()
}

/// Render a stored dimension set back as the modelled list, ordered by dimension name.
pub fn dimension_list(dimensions: &DimensionSet) -> Vec<Dimension> {
    dimensions
        .iter()
        .map(|(name, value)| Dimension {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

/// The region this request was signed for, defaulting to the emulator's own default region
/// when the request carries no SigV4 credential scope.
pub fn request_region(parts: &::http::request::Parts) -> String {
    ::emulator_server::sigv4_credential_scope(&parts.headers)
        .map_or_else(|| DEFAULT_REGION.to_string(), |scope| scope.region)
}

/// The region an unsigned request is answered in.
pub const DEFAULT_REGION: &str = "us-east-1";

/// The identity an alarm of any kind — metric, composite or log — and its history are held
/// under: the Region it lives in and its name.
///
/// An alarm is a REGIONAL resource: its ARN carries the Region
/// (`arn:aws:cloudwatch:Region:account-id:alarm:alarm-name`, `TagResourceInput$ResourceARN`)
/// and its name "must be unique within the Amazon Web Services account and Region"
/// (`PutMetricAlarmInput$AlarmName`) — so one name in two Regions is two independent alarms,
/// with their own configuration, state, history and tags. The Region is therefore part of the
/// key rather than merely part of what a read reports, so a write in one Region can never
/// replace, delete or move another Region's alarm, and a read in one Region never lists
/// another's.
///
/// Ordered by Region and then by name, which is the order a listing of ONE Region's alarms
/// walks them in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlarmKey {
    /// The Region the alarm lives in, as the request that wrote it was signed for.
    pub region: String,
    /// The alarm's name, unique within that Region across every kind of alarm.
    pub name: String,
}

impl AlarmKey {
    /// The key of the alarm `name` in the Region its own ARN `arn` names, falling back to
    /// [`DEFAULT_REGION`] for an alarm whose ARN is absent or names no Region — the Region an
    /// unsigned write would have stored it in.
    #[must_use]
    pub fn of_arn(arn: Option<&str>, name: &str) -> Self {
        let region = arn
            .and_then(::service_common::arn::parse)
            .map(|parsed| parsed.region)
            .filter(|region| !region.is_empty())
            .unwrap_or(DEFAULT_REGION);
        alarm_key(region, name)
    }
}

/// The key the alarm `name` of `region` is held under ([`AlarmKey`]).
pub fn alarm_key(region: &str, name: &str) -> AlarmKey {
    AlarmKey {
        region: region.to_string(),
        name: name.to_string(),
    }
}

/// The key the alarm REFERENCE `reference` — an alarm name or an alarm ARN, the two forms every
/// member naming an alarm accepts — is held under: an ARN names its own Region, and a bare name
/// is resolved in `region`, the Region of whoever is asking.
///
/// The seam a component of ANOTHER service resolves an alarm it was configured with through, so
/// an alarm named by ARN is read in the Region the ARN names and one named by name in the
/// caller's own Region, rather than in whichever Region happens to hold an alarm of that name.
pub fn alarm_reference_key(region: &str, reference: &str) -> AlarmKey {
    let name = alarm_rule_reference_name(reference);
    let arn_region = reference
        .starts_with("arn:")
        .then(|| ::service_common::arn::parse(reference))
        .flatten()
        .map(|parsed| parsed.region)
        .filter(|named| !named.is_empty());
    alarm_key(arn_region.unwrap_or(region), name)
}

/// A metric alarm's ARN: `arn:aws:cloudwatch:<region>:<account>:alarm:<AlarmName>`.
pub fn alarm_arn(region: &str, alarm_name: &str) -> String {
    ::engine::emulator_arn("cloudwatch", region, &format!("alarm:{alarm_name}"))
}

/// The ARN of the CloudWatch Logs scheduled query a log alarm's configuration names:
/// `arn:aws:logs:<region>:<account>:scheduled-query:<AlarmName>`.
///
/// "When you create a log alarm, the operation creates a service-managed CloudWatch Logs
/// scheduled query" (`PutLogAlarm`), whose ARN `DescribeAlarms` reports back
/// (`ScheduledQueryConfiguration$QueryARN`). It is derived from the alarm's own name, so it
/// is stable across reads and names the same managed query for the life of the alarm.
pub fn scheduled_query_arn(region: &str, alarm_name: &str) -> String {
    ::engine::emulator_arn("logs", region, &format!("scheduled-query:{alarm_name}"))
}

/// A metric stream's ARN: `arn:aws:cloudwatch:<region>:<account>:metric-stream/<Name>`.
pub fn metric_stream_arn(region: &str, name: &str) -> String {
    ::engine::emulator_arn("cloudwatch", region, &format!("metric-stream/{name}"))
}

/// A dashboard's ARN: `arn:aws:cloudwatch::<account>:dashboard/<DashboardName>`.
///
/// The Region segment is EMPTY because a dashboard is not a resource of one Region: "All
/// dashboards in your account are global, not region-specific." (`PutDashboard`), and the ARN
/// of a dashboard is documented as `arn:aws:cloudwatch::account-id:dashboard/dashboard-name`
/// (`TagResourceInput$ResourceARN`).
pub fn dashboard_arn(name: &str) -> String {
    ::engine::emulator_arn("cloudwatch", "", &format!("dashboard/{name}"))
}

/// How long a dashboard name may be: "The maximum length is 255"
/// (`PutDashboardInput$DashboardName`, `ListDashboardsInput$DashboardNamePrefix`).
pub const MAX_DASHBOARD_NAME_LEN: usize = 255;

/// How short a dashboard name may be: a dashboard is named, so a name of no characters names
/// no dashboard.
pub const MIN_DASHBOARD_NAME_LEN: usize = 1;

/// Why `value` is not a dashboard name, or `None` when it is one.
///
/// "The maximum length is 255, and valid characters are A-Z, a-z, 0-9, \"-\", and \"_\"."
/// (`PutDashboardInput$DashboardName`) — prose the model carries no `length` or `pattern` for,
/// so the boundary validator cannot refuse it and every operation that NAMES a dashboard
/// refuses it through this one rule. `field` is the member the value arrived in, so the
/// refusal names the field the caller got wrong.
pub fn dashboard_name_error(field: &str, value: &str) -> Option<String> {
    if value.chars().count() < MIN_DASHBOARD_NAME_LEN {
        return Some(format!(
            "The value for field {field} is too short. It must have length greater than or \
             equal to {MIN_DASHBOARD_NAME_LEN}.\n"
        ));
    }
    dashboard_field_error(field, value)
}

/// Why `value` is not a dashboard name PREFIX, or `None` when it is one.
///
/// The same rule as a dashboard NAME's, satisfied by the empty prefix, which selects every
/// dashboard: a prefix is the opening characters of a name, so a value carrying a character no
/// name may carry is the prefix of no name at all and is refused in the same sentence.
///
/// The member's own documentation lists the "." beside the dash and the underscore
/// (`ListDashboardsInput$DashboardNamePrefix`), and the SERVICE is narrower than that: the
/// sentence it refuses a prefix with names the set it accepts, and that set is the
/// alphanumerics, the dash and the underscore — so a prefix carrying a "." is refused like any
/// other character outside it, and this is the one rule both members are judged by.
pub fn dashboard_name_prefix_error(field: &str, value: &str) -> Option<String> {
    dashboard_field_error(field, value)
}

/// How CloudWatch refuses a LIST field holding more elements than it may carry: fixed text
/// naming the field and the cap, closed by the newline every field refusal of the dashboard
/// operations closes with.
///
/// A list over its cap is stated against the number of ELEMENTS it may hold, which is what
/// tells a caller to shorten the batch rather than the values in it; a VALUE over its own
/// length is stated as the length it broke ([`dashboard_field_error`]).
pub fn field_element_cap_message(field: &str, cap: usize) -> String {
    format!("Field {field} can contain up to {cap} elements.\n")
}

/// The same sentence for a LIST field holding fewer elements than it must: the field, that it
/// is required, and the floor it did not reach.
pub fn field_element_floor_message(field: &str, floor: usize) -> String {
    format!("Field {field} is required and has to contain at least {floor} element.\n")
}

/// The length and character rule every dashboard-name member states.
///
/// Both are worded the way CloudWatch words a field whose VALUE breaks its rule: "The value
/// for field `<field>` contains invalid characters. It can only contain alphanumerics, dash
/// (-) and underscore (_)." and "The value for field `<field>` is too long. It must have
/// length less than or equal to `<max>`.", each closed by a newline, so every field holding a
/// dashboard name reports its rule the same way.
///
/// The CHARACTERS are judged first: what a value is built from is what makes it a name at all,
/// so a value outside the set is told about that whether or not it is also longer than a name
/// may be.
fn dashboard_field_error(field: &str, value: &str) -> Option<String> {
    let admitted = value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
    if !admitted {
        return Some(format!(
            "The value for field {field} contains invalid characters. It can only contain \
             alphanumerics, dash (-) and underscore (_).\n"
        ));
    }
    (value.chars().count() > MAX_DASHBOARD_NAME_LEN).then(|| {
        format!(
            "The value for field {field} is too long. It must have length less than or equal \
             to {MAX_DASHBOARD_NAME_LEN}.\n"
        )
    })
}

/// How many dashboards one `ListDashboards` page holds: "ListDashboards returns up to 1000
/// results on one page. If there are more than 1000 dashboards, you can call ListDashboards
/// again and include the value you received for NextToken in the first call, to receive the
/// next 1000 results." (`ListDashboards`)
pub const DASHBOARDS_PAGE_SIZE: usize = 1_000;

/// The largest number of dashboards this in-memory store holds.
///
/// A capacity bound, not an AWS quota: the dashboard documents live in this process's memory,
/// so their number has to be finite. `PutDashboard` answers `LimitExceededException` ("The
/// operation exceeded one or more limits.") rather than growing without limit once it is
/// reached; replacing a dashboard that already exists adds none, so it is unaffected.
pub const MAX_DASHBOARDS: usize = 10_000;

/// The largest dashboard document this in-memory store holds, in bytes.
///
/// A capacity bound, not an AWS quota, for the same reason as [`MAX_DASHBOARDS`]: a document
/// lives in this process's memory, so its size has to be finite, and a body above this is
/// refused with `LimitExceededException` ("The operation exceeded one or more limits.") before
/// it is parsed, checked or stored. Orders of magnitude above the dashboards AWS's own console
/// writes, so no document a caller authors meets it.
pub const MAX_DASHBOARD_BODY_BYTES: usize = 1_048_576;

/// The identifier of the one dataset this service has: "Only the default dataset is
/// supported." (`GetDataset`), and `GetDatasetOutput$DatasetId` is modelled `^default$`.
pub const DEFAULT_DATASET_ID: &str = "default";

/// A dataset's ARN: `arn:aws:cloudwatch:<region>:<account>:dataset/<dataset_id>`
/// (`GetDatasetOutput$Arn`).
pub fn dataset_arn(region: &str, dataset_id: &str) -> String {
    ::engine::emulator_arn("cloudwatch", region, &format!("dataset/{dataset_id}"))
}

/// Whether `identifier` names the default dataset of `region` in this account.
///
/// "you can specify either `default` or the full dataset Amazon Resource Name (ARN) in the
/// format `arn:aws:cloudwatch:Region:account-id:dataset/default`"
/// (`GetDatasetInput$DatasetIdentifier`): the bare identifier names the dataset of the Region
/// the request was signed for, and an ARN names it only when it is that dataset's own ARN. An
/// ARN carrying another partition, Region or account names a dataset in a scope this endpoint
/// does not serve, so it names no dataset the caller can reach here.
pub fn names_default_dataset(identifier: &str, region: &str) -> bool {
    identifier == DEFAULT_DATASET_ID || identifier == dataset_arn(region, DEFAULT_DATASET_ID)
}

/// What a dataset is called in the `ResourceType` member of a refusal that names one.
pub const DATASET_RESOURCE_TYPE: &str = "Dataset";

/// Whether a query naming the account `account` asks for metrics of an account this endpoint can
/// answer from.
///
/// "The ID of the account where the metrics are located. If you are performing a
/// `GetMetricData` operation in a monitoring account, use this to specify which account to
/// retrieve this metric from." (`MetricDataQuery$AccountId`) — a monitoring account reads a
/// SOURCE account's metrics only where the two accounts are LINKED, so a query naming an
/// unlinked account asks for data the caller may not see. This emulator holds the metrics of the
/// one account it serves (`emulator_server::emulator_account_id`, which every datapoint
/// `PutMetricData` writes belongs to) and that account is linked to no other, so the caller's own
/// account — named or left out — is the only one a read here can answer from.
///
/// The ONE place a query's account becomes part of the identity a metric read resolves, so every
/// reader of a `MetricDataQuery` array scopes it the same way.
pub fn reads_metrics_of_own_account(account: Option<&str>) -> bool {
    account.is_none_or(|named| {
        named.is_empty() || named == ::emulator_server::emulator_account_id()
    })
}

/// How CloudWatch reports, on the RESULT of the query that asked for it, metric data of an
/// account the caller's account is not linked to.
///
/// A fixed sentence carrying nothing of the request: what a client repairs is the LINK between
/// the two accounts, and the account it named is already in the query it sent back as the
/// result's `Id`. Reported per result rather than refusing the request, because the other
/// queries of the same request are answered ("A list of messages with additional information
/// about the data returned", `MetricDataResult$Messages`).
pub const UNLINKED_METRIC_ACCOUNT_MESSAGE: &str = "Access denied when getting data - please \
     check that this account and the requested metric account are linked";

/// The ARN namespace of this service's own IAM actions, as an authorization failure names the
/// action it refused (`cloudwatch:GetDataset`).
const IAM_ACTION_NAMESPACE: &str = "cloudwatch";

/// How AWS states a request the caller is not allowed to make: who was refused, which action,
/// on which resource, and that nothing granted it.
///
/// The authorization layer in front of a service answers this for a resource the caller has no
/// grant for, which is a DIFFERENT answer from the resource not existing: a caller that may not
/// see a resource is never told whether it is there. The principal is the one this emulator's
/// credential speaks for (`service_common::caller_principal`), so the sentence names the
/// identity that really made the call, and the resource is the identifier the request carried.
///
/// Which POLICY the sentence says granted nothing follows from where the resource lives: a
/// resource of the caller's own account is reached through an identity-based policy, which is the
/// shared sentence with that one clause replaced. A resource in ANOTHER ACCOUNT is refused
/// before any policy is consulted at all ([`cross_account_message`]).
pub fn unauthorized_message(operation: &str, resource: &str) -> String {
    if let Some(account) = foreign_account(resource) {
        return cross_account_message(account);
    }
    let principal = ::service_common::caller_principal::ambient_user_arn();
    let action = format!("{IAM_ACTION_NAMESPACE}:{operation}");
    let refused = ::service_common::iam_authorization::not_authorized_by_resource_policy(
        &principal, &action, resource,
    );
    // The one clause that differs, applied to the shared sentence rather than written again:
    // which kind of policy granted nothing.
    refused.replace("no resource-based policy", "no identity-based policy")
}

/// How this service states a request naming a resource in ANOTHER ACCOUNT: the caller's own
/// account and the account the resource lives in, and nothing of the action, the identity or the
/// resource.
///
/// A cross-account reference is refused on the ACCOUNTS — the caller's credential speaks for one
/// account and the resource lives in another — rather than on a policy of either of them, which
/// is why this sentence names neither an action nor a policy. Stated here once, so every
/// operation of this service that resolves a resource by ARN refuses a foreign account's
/// resource alike.
pub fn cross_account_message(account: &str) -> String {
    format!(
        "Caller account {} is not authorized to access resource in account {account}",
        ::emulator_server::emulator_account_id()
    )
}

/// The account field of `resource` when it is an ARN of an account other than the one this
/// emulator serves, and `None` otherwise.
///
/// A value that is no ARN at all, or one carrying this account, names nothing in another account.
/// The comparison is against the account contract's own id
/// (`emulator_server::emulator_account_id`) rather than against a literal.
fn foreign_account(resource: &str) -> Option<&str> {
    ::service_common::arn::parse(resource)
        .map(|arn| arn.account)
        .filter(|account| {
            !account.is_empty() && *account != ::emulator_server::emulator_account_id()
        })
}

/// How CloudWatch states a dataset that carries no customer managed KMS key, for the operation
/// that can only act on one that does.
///
/// A fixed sentence carrying the dataset the REQUEST named — `DisassociateDatasetKmsKey` is
/// documented to fail "if the dataset has no associated KMS key", and the identifier is the
/// only part of the sentence a caller can vary.
pub fn no_dataset_kms_key_message(identifier: &str) -> String {
    format!("No CMK association found for dataset {identifier}.")
}

/// Why `value` is not the ARN of an IAM role, or `None` when it is one.
///
/// A member that carries "the Amazon Resource Name (ARN) of an IAM role that CloudWatch
/// assumes" (`PutLogAlarmInput$ActionLogLineRoleArn`,
/// `ScheduledQueryConfiguration$ScheduledQueryRoleARN`) names an IAM role, so a value that is
/// not a role ARN at all could never be assumed by anything. Whether the role EXISTS, and
/// whether CloudWatch may assume it, is not decided here: that is settled when the query runs
/// and is reported on the alarm, not refused at configuration time.
pub fn role_arn_error(member: &str, value: &str) -> Option<String> {
    (!is_role_arn(value)).then(|| format!("{member} is not the ARN of an IAM role: {value}"))
}

/// Whether `value` is the ARN of an IAM role: `arn:<partition>:iam::<account>:role/<name>`.
///
/// The vendor-and-resource-type half is the shared requirement every member documented as the
/// ARN of an IAM role is judged by (`service_common::arn::IAM_ROLE`), so this crate and every
/// other service agree on what a role ARN is; the rest are the fields that requirement leaves
/// to the member — IAM is a global service, so a role's ARN carries no Region; it names an
/// account; and the role itself is named.
///
/// WHOSE account it names stays with the scope rule ([`foreign_arn_scope`]) — which is why
/// this is not `service_common::iam_role::role_name`, the reading that resolves a role of THIS
/// account: a role of another account IS a role ARN, and a member that requires its own
/// account says so in its own words rather than calling the value malformed.
pub fn is_role_arn(value: &str) -> bool {
    // ONE parse of the value: the shared requirement's own vendor-and-resource-type test is
    // re-stated against those fields rather than run as a second parse of the same string.
    ::service_common::arn::parse_of(value, ::service_common::arn::IAM_ROLE.vendor).is_some_and(
        |arn| {
            ::service_common::arn::IAM_ROLE
                .resource_type
                .is_none_or(|kind| arn.resource_type() == kind)
                && arn.region.is_empty()
                && !arn.account.is_empty()
                && arn
                    .resource
                    .strip_prefix("role/")
                    .is_some_and(|name| !name.is_empty())
        },
    )
}

/// The time units a `rate()` schedule expression accepts, each in its singular and plural
/// form: "Specify a `rate()` expression, for example `rate(5 minutes)`."
/// (`ScheduleConfiguration$ScheduleExpression`).
const RATE_UNITS: [&str; 6] = ["minute", "minutes", "hour", "hours", "day", "days"];

/// How many whitespace-separated fields a `cron()` schedule expression carries.
///
/// Five is the standard cron syntax the underlying scheduled query documents ("The expression
/// uses standard cron syntax and supports minute-level precision" — CloudWatch Logs
/// `CreateScheduledQuery$scheduleExpression`); six is that syntax with the year field AWS
/// schedule expressions add.
const CRON_FIELDS: [usize; 2] = [5, 6];

/// Why `expression` is not a schedule expression the underlying scheduled query can run on,
/// or `None` when it is one.
///
/// "The schedule expression that defines how often the underlying CloudWatch Logs scheduled
/// query runs. Specify a `rate()` expression, for example `rate(5 minutes)`."
/// (`ScheduleConfiguration$ScheduleExpression`), and the scheduled query itself takes a cron
/// expression (CloudWatch Logs `CreateScheduledQuery$scheduleExpression`) — so a schedule is
/// either a rate of a positive number of a documented time unit, or a cron expression.
pub fn schedule_expression_error(expression: &str) -> Option<String> {
    let trimmed = expression.trim();
    let inside = trimmed.strip_suffix(')');
    if let Some(rate) = inside.and_then(|head| head.strip_prefix("rate(")) {
        let fields: Vec<&str> = rate.split_whitespace().collect();
        let valid = matches!(fields.as_slice(), [value, unit]
            if value.parse::<u64>().is_ok_and(|value| value >= 1) && RATE_UNITS.contains(unit));
        return (!valid).then(|| {
            format!(
                "ScheduleExpression must be a rate of a positive number of {}: {expression}",
                RATE_UNITS.join(", ")
            )
        });
    }
    if let Some(cron) = inside.and_then(|head| head.strip_prefix("cron(")) {
        let fields = cron.split_whitespace().count();
        return (!CRON_FIELDS.contains(&fields)).then(|| {
            format!(
                "ScheduleExpression carries {fields} cron fields, and a cron expression has {} \
                 or {}: {expression}",
                CRON_FIELDS[0], CRON_FIELDS[1]
            )
        });
    }
    Some(format!(
        "ScheduleExpression is neither a rate() nor a cron() expression: {expression}"
    ))
}

/// A running metric stream: "The state of the metric stream. The possible values are
/// `running` and `stopped`." (`GetMetricStreamOutput$State`) — `PutMetricStream` creates a
/// stream in this state, and only `StopMetricStreams` moves it out of it.
pub const METRIC_STREAM_RUNNING: &str = "running";

/// The identity of one metric stream: the Region it lives in and its name.
///
/// A metric stream is a REGIONAL resource — its ARN carries the Region
/// (`arn:aws:cloudwatch:Region:account-id:metric-stream/metric-stream-name`,
/// `TagResourceInput$ResourceARN`) and its name "must be unique within the account and Region"
/// (`PutMetricStreamInput$Name`) — so one name in two Regions is two independent streams, with
/// their own filters, their own state and their own ARN. The Region is therefore part of the
/// key the store holds a stream under rather than merely part of what it reports, so a write
/// in one Region cannot reach another's stream.
///
/// Ordered by Region and then by name, which is the order a listing of ONE Region's streams
/// walks them in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MetricStreamKey {
    /// The Region the stream lives in, as the request that wrote it was signed for.
    pub region: String,
    /// The stream's name, unique within that Region.
    pub name: String,
}

/// The key the metric stream `name` of `region` is held under.
pub fn metric_stream_key(region: &str, name: &str) -> MetricStreamKey {
    MetricStreamKey {
        region: region.to_string(),
        name: name.to_string(),
    }
}

/// A stopped metric stream: the other of the two values
/// (`GetMetricStreamOutput$State`) — `StopMetricStreams` moves a stream into this state and
/// `StartMetricStreams` moves it back.
pub const METRIC_STREAM_STOPPED: &str = "stopped";

/// How CloudWatch states a metric-stream name that is not one a stream can carry.
///
/// A fixed sentence with no variable part: the member's own rule is published
/// ("Valid characters are A-Z, a-z, 0-9, \"-\" and \"_\".", `PutMetricStreamInput$Name`), so
/// the refusal names the fault rather than echoing the value. Every operation that acts on or
/// reports the stream a NAME identifies refuses one the same way, which is why the sentence
/// lives here.
pub const INVALID_METRIC_STREAM_NAME: &str = "Invalid Name";

/// How CloudWatch states a metric stream's `RoleArn` that is not the ARN of an IAM role —
/// the same fixed form as [`INVALID_METRIC_STREAM_NAME`], and for the same reason.
pub const INVALID_METRIC_STREAM_ROLE_ARN: &str = "Invalid Role ARN";

/// Whether `name` is a name a metric stream can carry: "Valid characters are A-Z, a-z, 0-9,
/// \"-\" and \"_\"." (`PutMetricStreamInput$Name`) — prose the model carries no `pattern`
/// for, so the boundary validator cannot judge it and every metric-stream operation judges
/// it here. The LENGTH is the model's own (`MetricStreamName`, 1..255) and is not re-checked.
pub fn is_metric_stream_name(name: &str) -> bool {
    name.chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_')
}

/// [`INVALID_METRIC_STREAM_NAME`] when `name` is no metric-stream name, else `None`.
///
/// The one entry point every metric-stream operation that ACTS ON or REPORTS the stream a
/// name identifies refuses a bad NAME through, so none of them can answer one name two ways.
/// `DeleteMetricStream` is not one of them: it asks for the ABSENCE of a stream under the
/// name, which a name no stream can carry already satisfies, so it accepts one.
pub fn metric_stream_name_error(name: &str) -> Option<&'static str> {
    (!is_metric_stream_name(name)).then_some(INVALID_METRIC_STREAM_NAME)
}

/// [`INVALID_METRIC_STREAM_ROLE_ARN`] when `value` is not the ARN of an IAM role, else
/// `None`.
///
/// "The ARN of an IAM role that this metric stream will use to access Amazon Kinesis Data
/// Firehose resources." (`PutMetricStreamInput$RoleArn`) — a value that is no role ARN names
/// no role to assume, so the stream it configures could never deliver anything.
pub fn metric_stream_role_arn_error(value: &str) -> Option<&'static str> {
    (!is_role_arn(value)).then_some(INVALID_METRIC_STREAM_ROLE_ARN)
}

/// Encode a pagination cursor — the key the NEXT page starts at — as an opaque token.
///
/// Hex keeps the token opaque to the caller and, unlike the bare key, makes a token the
/// service did not mint detectable, which is what lets a paginating operation refuse a
/// malformed `NextToken` instead of silently treating it as a key.
pub fn encode_page_token(start_at: &str) -> String {
    ::hex::encode(start_at.as_bytes())
}

/// Decode a pagination cursor minted by [`encode_page_token`]; `None` for anything else.
pub fn decode_page_token(token: &str) -> Option<String> {
    String::from_utf8(::hex::decode(token).ok()?).ok()
}

/// The opaque form a pagination token is carried in: a base64 blob, padded or not, in either of
/// the two alphabets a service encodes one with — the URL-safe one, which lets a token travel in
/// a query string unescaped, and the standard one.
///
/// Read as loosely as the FORM allows: either alphabet, the padding there or not, and the bits
/// the last symbol leaves over not held against the value, because what is asked of a token here
/// is only whether it is a blob at all — not what its bytes say, which is the cursor's question
/// ([`decode_page_token`]). What no blob can have is a symbol outside both alphabets, or a symbol
/// count that encodes no whole number of bytes.
///
/// This is the form ASSUMED of a token, measured from how the refusals differ rather than stated
/// by the model: a service carries its tokens in one of these alphabets, and what separates the
/// two refusals below is exactly whether the value could be read in one at all. The cursor this
/// service mints is hex-encoded, which is inside both ([`encode_page_token`]), so a token of its
/// own is always a readable blob and is judged only on the cursor it carries.
const PAGE_TOKEN_BLOBS: [::base64::engine::general_purpose::GeneralPurpose; 2] = [
    page_token_blob(&::base64::alphabet::URL_SAFE),
    page_token_blob(&::base64::alphabet::STANDARD),
];

/// One reader of that form, over `alphabet`.
const fn page_token_blob(
    alphabet: &'static ::base64::alphabet::Alphabet,
) -> ::base64::engine::general_purpose::GeneralPurpose {
    ::base64::engine::general_purpose::GeneralPurpose::new(
        alphabet,
        ::base64::engine::general_purpose::GeneralPurposeConfig::new()
            .with_decode_padding_mode(::base64::engine::DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    )
}

/// Whether `token` reads as a pagination token AT ALL: an opaque blob of the form one is carried
/// in ([`PAGE_TOKEN_BLOBS`]), whatever its bytes turn out to say.
///
/// The FIRST of the two questions a paginated read asks about a `NextToken`, and the coarser one:
/// a value whose characters or whose length no blob has is not a token of any service, where one
/// that is a blob may still be a token this service did not mint — which is the second question,
/// the cursor it carries ([`decode_page_token`]). The two are different faults to the caller that
/// sent it, so an operation whose refusal says WHICH reads them apart here, through the
/// maintained codec rather than a second alphabet table. Every cursor this service mints is such
/// a blob ([`encode_page_token`]), so a token of its own only ever fails the second question.
#[must_use]
pub fn reads_as_a_page_token(token: &str) -> bool {
    PAGE_TOKEN_BLOBS
        .iter()
        .any(|blob| ::base64::Engine::decode(blob, token).is_ok())
}

/// The token a paginated request asks its page to resume from, or `None` when it asks for the
/// FIRST page.
///
/// An EMPTY `NextToken` is not a token: the member is a plain string (`NextToken` declares no
/// constraint at all), so an empty one satisfies the schema, and the only page it can name is
/// the first — a caller that passed the absent token of a finished enumeration straight back in
/// is asking for the first page, not offering a cursor to refuse. Shared by every paginated
/// read of this service, so one rule decides what counts as a token for all of them.
pub fn requested_page(token: Option<&str>) -> Option<&str> {
    token.filter(|token| !token.is_empty())
}

/// Where one page of a listing of this service starts, as the request's `NextToken` names it.
///
/// A token names a POSITION in the enumeration — "The token returned by a previous call to
/// indicate that there is more data available." (`DescribeAlarmsInput$NextToken`), "The token
/// returned from a previous call to indicate where to continue retrieving results."
/// (`ListAlarmMuteRulesInput$NextToken`), "The token that marks the start of the next batch of
/// returned results." (`DescribeAlarmsOutput$NextToken`) — so a request asks for the beginning
/// of the enumeration, or for the item a cursor names, which may be a key no item of the
/// selection sits at or after and therefore its end.
///
/// Shared by every listing of this service that SERVES a token it cannot read instead of
/// refusing one, so one rule decides what such a token does: a token NAMES a position, and a
/// value a listing cannot read a position out of names none — so the request is answered as if
/// it had carried no token at all, the FIRST page, still scoped by every other filter the
/// request named. A listing that refuses such a token instead reads the cursor itself
/// ([`decode_page_token`]) and words the refusal its own model declares
/// ([`invalid_next_token_message`]).
pub enum ResumedAt {
    /// The beginning: what a request carrying no token at all asks for, and what one carrying a
    /// token no position can be read out of asks for too.
    TheFirstItem,
    /// The item the token's cursor names — the one the page that minted it stopped before, so
    /// the continuation delivers that item and what follows it. A cursor naming a key past every
    /// item of the selection names its end, which holds no item and owes no token
    /// ([`ResumedAt::page_of`]).
    TheItemNamed(String),
}

impl ResumedAt {
    /// Which of the two `token` asks for.
    ///
    /// An EMPTY `NextToken` is no token at all and asks for the first page, the one rule every
    /// paginated read of this service shares ([`requested_page`]). A value this listing did not
    /// mint carries no cursor of this enumeration ([`decode_page_token`]) and so names no
    /// position in it: a listing that serves such a token rather than refusing it is served the
    /// page a request naming no position is served, which is the first one.
    #[must_use]
    pub fn of(token: Option<&str>) -> Self {
        match requested_page(token).and_then(decode_page_token) {
            Some(cursor) => Self::TheItemNamed(cursor),
            None => Self::TheFirstItem,
        }
    }

    /// The page this position asks for, cut out of `selected` — the whole selection in the
    /// listing's own order — at the size the request asked for, paired with the token the walk
    /// owes after it. `key` is an item's cursor key, the value `selected` is ordered by.
    ///
    /// The cursor is the key of the item the NEXT page starts at, so a token is owed only while
    /// an item is left over beyond the page just cut: the last page carrying items carries no
    /// token, and the page asked for past the end of the selection carries neither items nor a
    /// token. Every page a walk is served therefore holds only items it has not delivered yet.
    #[must_use]
    pub fn page_of<'a, T>(
        &self,
        selected: &'a [T],
        page_size: usize,
        key: impl Fn(&T) -> &str,
    ) -> ListingPage<'a, T> {
        // The listing's own order is the caller's — a key is both the paging order and the
        // cursor — so the position is located in that order: the page starts at the first item
        // whose key does not sort before the cursor.
        let from = match self {
            Self::TheFirstItem => 0,
            Self::TheItemNamed(cursor) => {
                selected.partition_point(|item| key(item) < cursor.as_str())
            }
        };
        let remainder = selected.get(from..).unwrap_or_default();
        let items = remainder.get(..page_size).unwrap_or(remainder);
        let next_token = remainder
            .get(page_size)
            .map(|item| encode_page_token(key(item)));
        ListingPage { items, next_token }
    }
}

/// One page of a listing of this service: the items it delivers and the token the walk owes
/// after it ([`ResumedAt::page_of`]).
pub struct ListingPage<'a, T> {
    /// The items this page delivers, at most as many as the request asked for.
    pub items: &'a [T],
    /// The cursor the page after this one resumes from: "If this field is absent, there are no
    /// more results to retrieve." (`ListAlarmMuteRulesOutput$NextToken`).
    pub next_token: Option<String>,
}

/// How a listing of this service that quotes an unusable `NextToken` refuses one it cannot
/// resume from: the fixed text of the class, then the value the request carried.
///
/// The token is the one VARIABLE part of the sentence — it is the value at fault, and quoting it
/// is what tells a caller which of the tokens it is holding was not accepted — so the sentence is
/// built from the request rather than written out per operation.
///
/// WHICH listings state it this way is a property of the operation, and one of this service's
/// listings states the same class WITHOUT the token: the metric-stream listing carries the bare
/// sentence its own recordings show (`crate::ops::list_metric_streams`), the Contributor Insights
/// listings their coded one ([`insight_rule_records::invalid_page_token_message`]), and two reads
/// refuse such a token not at all because they serve a page instead: the alarm listing and the
/// alarm mute rule listing both read a token naming no position as no token at all and serve the
/// FIRST page ([`ResumedAt`]). So this
/// is the sentence of the reads recorded quoting
/// the token — the alarm HISTORY listing and the alarm CONTRIBUTOR read
/// (`crate::ops::describe_alarm_contributors`) — not a fourth wording of one class.
#[must_use]
pub fn invalid_next_token_message(token: &str) -> String {
    format!("{INVALID_NEXT_TOKEN}{token}")
}

/// The fixed half of that sentence, up to and including the separator the value follows.
const INVALID_NEXT_TOKEN: &str = "Invalid NextToken : ";

/// The largest number of distinct time series this in-memory store holds.
///
/// A capacity bound, not an AWS quota: the store lives in this process's memory, so the
/// number of series a caller can create has to be finite. `PutMetricData` answers
/// `LimitExceededFault` rather than growing without limit once it is reached; appending to
/// a series that already exists is unaffected.
pub const MAX_SERIES: usize = 20_000;

/// The largest number of datapoints retained per series. Reaching it evicts the OLDEST
/// datapoints, the same direction CloudWatch's own retention ages data out in, so a
/// long-running emulator's memory stays bounded while recent reads stay exact.
pub const MAX_DATAPOINTS_PER_SERIES: usize = 50_000;

/// The resolution a count this service publishes about ITSELF is stored at
/// ([`ComAmazonawsCloudwatchGraniteserviceversion20100801State::append_self_metered_count`]):
/// the regular one-minute resolution (`MetricDatum$StorageResolution`: "This field is optional,
/// if you do not specify it the default of 60 is used"), so such a count is aggregated in the
/// minute it happened in.
pub const SELF_METERED_STORAGE_RESOLUTION: i32 = 60;

/// What a read that asks for more data points than one call returns is told.
///
/// "The maximum number of data points returned from a single call is 1,440. If you request
/// more than 1,440 data points, CloudWatch returns an error. To reduce the number of data
/// points, you can narrow the specified time range and make multiple requests across adjacent
/// time ranges, or you can increase the specified period." (`GetMetricStatistics`) — the
/// sentence states what the request asked for, the cap it broke, and the two remedies, so the
/// caller can turn it into a request that is served. Both numbers come from the request and
/// the cap, never from fixed text.
///
/// One wording for every read whose answer is one datapoint per period of a caller-chosen
/// window, since the condition and the two remedies are the same whichever of them asked:
/// `GetMetricStatistics` over a metric's series, and `GetInsightRuleReport` over a Contributor
/// Insights rule's.
pub fn datapoint_cap_exceeded(requested: f64, cap: f64) -> String {
    format!(
        "You have requested up to {requested:.0} datapoints, which exceeds the limit of \
         {cap:.0}. You may reduce the datapoints requested by increasing Period, or decreasing \
         the time range."
    )
}

/// How CloudWatch states that an alarm quota is full, which is the modelled fault's own
/// sentence: "The quota for alarms for this customer has already been reached."
/// (`LimitExceededFault`) — wholly fixed text, naming neither the quota it is nor the value
/// that reached it, so every alarm quota reports the same sentence under the same code.
pub const ALARM_QUOTA_REACHED: &str =
    "The quota for alarms for this customer has already been reached.";

/// CloudWatch's published alarm quota: 5,000 alarms per Region per account — which is also
/// what `LimitExceededFault` ("The quota for alarms for this customer has already been
/// reached") reports on `PutMetricAlarm`.
pub const MAX_ALARMS: usize = 5_000;

/// CloudWatch's published quota for the alarms that watch a Metrics Insights QUERY: 200 per
/// Region per account, a ceiling of its own well under the alarm quota as a whole
/// ([`MAX_ALARMS`]), because each such alarm re-runs a query over the metric catalogue every
/// time it is evaluated rather than reading one stored series.
///
/// Reaching it is the same CLASS and the same sentence as reaching the alarm quota
/// ([`ALARM_QUOTA_REACHED`], the modelled fault's own text): both say a quota for this
/// account's alarms is full.
pub const MAX_METRICS_INSIGHTS_ALARMS: usize = 200;

/// Whether any query of `queries` states a Metrics Insights query as its expression.
///
/// "This field can contain either a Metrics Insights query, or a metric math expression."
/// (`MetricDataQuery$Expression`) — read through the one reading of that member this crate has
/// ([`metric_math::is_metrics_insights_query`]). The ONE place that decides it, so the array a
/// write carries and the array a stored alarm holds are judged by one rule and the quota's
/// counting axis cannot drift.
pub fn queries_a_metrics_insights_query(queries: &[MetricDataQuery]) -> bool {
    queries
        .iter()
        .filter_map(|query| query.expression.as_deref())
        .any(metric_math::is_metrics_insights_query)
}

/// Whether `alarm` watches a Metrics Insights query: whether any query of its `Metrics` array
/// states one ([`queries_a_metrics_insights_query`]).
pub fn watches_a_metrics_insights_query(alarm: &MetricAlarm) -> bool {
    queries_a_metrics_insights_query(alarm.metrics.as_deref().unwrap_or_default())
}

/// An alarm's action list as the stored alarm carries it, and so as every reader of an alarm
/// reports it: the actions the request configured, and the EMPTY list when it configured none.
///
/// `OKActions`, `AlarmActions` and `InsufficientDataActions` are `ResourceList`s of
/// `length 0..5` on every alarm writer, so "no action" is a list of none rather than no list:
/// a caller iterating a described alarm's actions, or reading one alarm to write it back, is
/// never left telling an empty list from an absent one. Shared by the alarm writers so one
/// rule answers them all.
pub fn configured_actions(actions: Option<&[String]>) -> Option<Vec<String>> {
    configured_list(actions)
}

/// One list member of a request as the stored resource carries it, and so as every reader of
/// that resource reports it: the entries the request named, and the EMPTY list when it named
/// none.
///
/// The protocols this service is served over cannot express the difference: on the query
/// protocol an omitted list and an empty one are the same bytes — neither carries a
/// `<member>.member.N` key — so a reader that reported them differently would show a caller a
/// change between two requests that were identical on the wire. A list member whose model
/// admits none of its entries (`length 0..n`) therefore reads back as the list it names, and
/// "none" is a list of none rather than no list.
pub fn configured_list<T: Clone>(entries: Option<&[T]>) -> Option<Vec<T>> {
    Some(entries.unwrap_or_default().to_vec())
}

/// The Region segment of `value` when it is an ARN that names a Region, else `None`.
///
/// Read through the ONE ARN parse (`service_common::arn`), so this service and every other
/// read the same form. A value that is not a well-formed ARN names no Region, and neither does
/// an ARN whose Region field is EMPTY: a resource that is not Region-scoped is named that way,
/// which is why the action values this operation documents include
/// `arn:aws:ssm-incidents::<account-id>:responseplan/<response-plan-name>`
/// (`PutMetricAlarmInput$AlarmActions`).
fn arn_region(value: &str) -> Option<&str> {
    let region = ::service_common::arn::parse(value)?.region;
    (!region.is_empty()).then_some(region)
}

/// Why one of the actions in `actions` names a Region other than `region`, or `None` when none
/// of them does.
///
/// CloudWatch executes an alarm's actions in the Region the alarm itself lives in, so an
/// action naming another Region is one the alarm could never carry out: the whole request is
/// refused rather than stored, and the refusal names the Region the request asked for and the
/// one this endpoint acts in. Shared by the alarm writers, whose `OKActions`, `AlarmActions`
/// and `InsufficientDataActions` carry the same action values.
pub fn foreign_action_region_error(
    actions: [Option<&[String]>; 3],
    region: &str,
) -> Option<String> {
    actions
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|action| arn_region(action))
        .find(|named| *named != region)
        .map(|named| format!("Invalid region {named} specified. Only {region} is supported."))
}

/// Which part of this endpoint's scope an ARN falls outside of ([`foreign_arn_scope`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeignArnScope {
    /// The ARN names another Region, or another AWS partition: either way the resource it
    /// names is in another location than the one serving the request.
    Location,
    /// The ARN names another account.
    Account,
}

/// Which part of the scope of a resource this endpoint holds in `region` the ARN `value` falls
/// outside of, or `None` when it names a resource inside that scope.
///
/// A resource configured to use another AWS resource reaches it with this account's own
/// credentials, in the location the configuration itself lives in, so an ARN naming another
/// account — or another Region or partition, when the resource it names is Region-scoped —
/// names something the configuration could never reach. What it is judged against is what this
/// emulator itself hands out: the partition every ARN it mints carries ([`serving_partition`]),
/// the Region the request is served in, and this account's own id. An ARN naming no Region
/// (`arn:aws:iam::<account>:role/…`, a resource that is not Region-scoped) is judged on its
/// partition and account alone.
///
/// A value that is no well-formed ARN is not judged here: it names no account or Region to
/// compare, so its own member's form rule decides it. The WORDS of a refusal are the caller's,
/// because they name the resource being configured.
pub fn foreign_arn_scope(value: &str, region: &str) -> Option<ForeignArnScope> {
    let named = ::service_common::arn::parse(value)?;
    let serving = serving_partition();
    if (!serving.is_empty() && named.partition != serving)
        || (!named.region.is_empty() && named.region != region)
    {
        return Some(ForeignArnScope::Location);
    }
    (named.account != ::emulator_server::emulator_account_id())
        .then_some(ForeignArnScope::Account)
}

/// The partition every ARN this emulator mints carries.
///
/// Read ONCE off the ARN builder the whole emulator mints with (`engine`'s) and through the one
/// ARN parse (`service_common::arn`), so what a request is judged against is exactly what the
/// service hands out and nothing here reads the ARN form a second time. A partition is not
/// Region- or service-specific, so any ARN the builder renders carries the same one.
fn serving_partition() -> &'static str {
    static PARTITION: ::std::sync::OnceLock<String> = ::std::sync::OnceLock::new();
    PARTITION.get_or_init(|| {
        let minted = ::engine::emulator_arn("cloudwatch", "", "scope");
        ::service_common::arn::parse(&minted)
            .map(|arn| arn.partition.to_owned())
            // The builder renders every field that parse requires, so this cannot miss; an
            // unreadable reference leaves the partition UNJUDGED rather than making every ARN
            // foreign, so a change to the builder could never turn into a wall of refusals.
            .unwrap_or_default()
    })
}

/// The largest number of history items retained per alarm. Reaching it evicts the OLDEST,
/// so repeated configuration or state updates cannot grow memory without limit.
pub const MAX_HISTORY_ITEMS_PER_ALARM: usize = 1_000;

/// The largest number of ALARMS whose history this in-memory store holds.
///
/// A capacity bound, not an AWS quota, and a separate one from [`MAX_ALARMS`]: an alarm's
/// history outlives the alarm itself, so the number of histories is not bounded by how many
/// alarms exist and has to be bounded here — the records live in this process's memory, so
/// their number has to be finite. Reaching it evicts the history whose NEWEST item is the
/// oldest, the same direction retention ages history out in, so recent reads stay exact.
pub const MAX_ALARM_HISTORIES: usize = 10_000;

/// How many tags one CloudWatch resource may carry: "You can associate as many as 50 tags
/// with a rule." (`PutInsightRuleInput$Tags`) — the same 50 every taggable resource of this
/// service takes ("You can associate as many as 50 tags with a metric stream.",
/// `PutMetricStreamInput$Tags`), which is why the bound lives here rather than per operation.
pub const MAX_TAGS_PER_RESOURCE: usize = 50;

/// Why `tags` is more tags than one `resource` may carry, or `None` when it is not. The
/// caller renders the sentence through whichever parameter fault its own model declares.
pub fn tag_count_error(resource: &str, tags: Option<&[Tag]>) -> Option<String> {
    let count = tags.map_or(0, <[Tag]>::len);
    (count > MAX_TAGS_PER_RESOURCE).then(|| {
        format!(
            "a {resource} can be associated with at most {MAX_TAGS_PER_RESOURCE} tags; \
             got {count}"
        )
    })
}

/// The characters a tag KEY carries beyond letters and digits: "The following basic
/// restrictions apply to tags: […] Allowed characters are letters, numbers, spaces
/// representable in UTF-8, and the following characters: + - = . _ : / @" (the tag
/// restrictions every AWS service's tags are subject to, which the model states no pattern
/// for).
const TAG_KEY_PUNCTUATION: [char; 8] = ['+', '-', '=', '.', '_', ':', '/', '@'];

/// The prefix AWS reserves for the tags its OWN services write: "Do not use the aws: prefix in
/// your tag names or values because it is reserved for AWS use. You can't edit or delete tag
/// names or values with this prefix."
///
/// Matched without regard to case, because the prefix is reserved as a NAME rather than as
/// those three bytes: a key spelled in any case of it is a key the caller could neither edit
/// nor delete through the same API.
const RESERVED_TAG_PREFIX: &str = "aws:";

/// Why `tags` carries a key this service will not store, or `None` when every key is one it
/// will.
///
/// A property of the KEY alone: a key built from a character outside the set tags are
/// restricted to ([`TAG_KEY_PUNCTUATION`]) is a value the service cannot hold. CloudWatch
/// answers that with its parameter-value CODE alone and no sentence, which is why this is a
/// predicate rather than a message: the caller renders the class, and the member at fault is
/// not stated.
///
/// The LENGTH of a key and of a value are the model's own constraints (`TagKey` 1..128,
/// `TagValue` 0..256) and are not re-checked here.
pub fn names_an_unusable_tag_key(tags: &[Tag]) -> bool {
    let holds = |key: &str| {
        !key.is_empty()
            && key.chars().all(|character| {
                character.is_alphanumeric()
                    || character == ' '
                    || TAG_KEY_PUNCTUATION.contains(&character)
            })
    };
    tags.iter().any(|tag| !holds(tag.key.as_str()))
}

/// Whether `tags` names a key under the prefix AWS reserves for its own
/// ([`RESERVED_TAG_PREFIX`]).
///
/// A different refusal from the character rule above, and a different CLASS: the prefix is
/// reserved for the tags AWS's own services write, so writing one is not a value the service
/// cannot read but an action the caller is not allowed to take — which is the authorization
/// class, and is why this is reported separately from [`names_an_unusable_tag_key`].
pub fn names_a_reserved_tag_key(tags: &[Tag]) -> bool {
    tags.iter().any(|tag| {
        tag.key
            .to_ascii_lowercase()
            .starts_with(RESERVED_TAG_PREFIX)
    })
}

/// How CloudWatch states that refusal: the sentence the recorded refusal of such a key
/// carries, naming the prefix it reserves and that a caller may not write a tag under it in any
/// case of it. Nothing of the request is part of it.
pub const RESERVED_TAG_KEY_DENIED: &str =
    "The provided tag keys must not start with any case of \"aws:\"";

/// The kind of CloudWatch resource an `AmazonResourceName` names, for the operations that
/// read and write a resource's tags: "Currently, the only CloudWatch resources that can be
/// tagged are alarms, dashboards, metric streams and Contributor Insights rules."
/// (`TagResource`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggableKind {
    /// An alarm — metric, composite or log — whose ARN's resource part is `alarm:<name>`.
    Alarm,
    /// A dashboard, whose ARN's resource part is `dashboard/<name>`.
    Dashboard,
    /// A metric stream, whose ARN's resource part is `metric-stream/<name>`.
    MetricStream,
    /// A Contributor Insights rule, whose ARN's resource part is `insight-rule/<name>`.
    InsightRule,
}

impl TaggableKind {
    /// The `ResourceType` a `ResourceNotFoundException` about a resource of this kind
    /// reports.
    pub fn resource_type(self) -> &'static str {
        match self {
            Self::Alarm => "Alarm",
            Self::Dashboard => "Dashboard",
            Self::MetricStream => "MetricStream",
            Self::InsightRule => "InsightRule",
        }
    }
}

/// The taggable resource one ARN names: its kind, the name the store holding that kind
/// keys on, and the Region the ARN scopes it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaggableResource<'a> {
    /// Which of this service's resources the ARN names.
    pub kind: TaggableKind,
    /// The resource's name, as the ARN's resource part carries it.
    pub name: &'a str,
    /// The Region field of the ARN, EMPTY for a resource whose ARN carries none (a dashboard
    /// is global). It is part of the identity only of the kinds this store keys by Region
    /// ([`MetricStreamKey`]).
    pub region: &'a str,
}

/// The resource-part prefix each taggable kind's ARN carries: "The ARN format of an alarm is
/// arn:aws:cloudwatch:Region:account-id:alarm:alarm-name The ARN format of a Contributor
/// Insights rule is arn:aws:cloudwatch:Region:account-id:insight-rule/insight-rule-name The
/// ARN format of a dashboard is arn:aws:cloudwatch::account-id:dashboard/dashboard-name The
/// ARN format of a metric stream is
/// arn:aws:cloudwatch:Region:account-id:metric-stream/metric-stream-name"
/// (`TagResourceInput$ResourceARN`).
const TAGGABLE_ARN_PREFIXES: [(&str, TaggableKind); 4] = [
    ("alarm:", TaggableKind::Alarm),
    ("dashboard/", TaggableKind::Dashboard),
    ("insight-rule/", TaggableKind::InsightRule),
    ("metric-stream/", TaggableKind::MetricStream),
];

/// The ARN namespace of this service's resources, the vendor field every ARN it tags
/// carries (`aws.api#service$arnNamespace`).
const ARN_NAMESPACE: &str = "cloudwatch";

/// The CloudWatch resource `arn` names, or `None` when `arn` is not the ARN of a resource
/// this service can tag.
///
/// The ARN itself is read by the one shared parse, so this service cannot disagree with
/// another about what an ARN is; only the resource-part prefixes above are this service's.
/// The resource is resolved from its KIND, its NAME and — for the kinds this store keys by
/// Region — the ARN's own Region field; the partition and account fields are not part of that
/// key.
pub fn parse_taggable_arn(arn: &str) -> Option<TaggableResource<'_>> {
    let parsed = ::service_common::arn::parse_of(arn, ARN_NAMESPACE)?;
    let resource = parsed.resource;
    TAGGABLE_ARN_PREFIXES.iter().find_map(|(prefix, kind)| {
        resource
            .strip_prefix(prefix)
            .filter(|name| !name.is_empty())
            .map(|name| TaggableResource {
                kind: *kind,
                name,
                region: parsed.region,
            })
    })
}

/// The CloudWatch resource `arn` names, or the sentence saying why it names none. Every
/// operation that takes a `ResourceARN` resolves it through this one rule and renders the
/// sentence through whichever parameter fault its own model declares.
///
/// The sentence states the REQUIREMENT the member carries — that its value be an ARN of a
/// resource of this service — and quotes the value the request supplied, which is its only
/// variable part. It enumerates no resource KIND: which kinds are taggable is the member's
/// own documentation (`TagResourceInput$ResourceARN`), and a refusal that lists them states
/// more than the requirement a caller has to satisfy.
pub fn taggable_resource(arn: &str) -> Result<TaggableResource<'_>, String> {
    parse_taggable_arn(arn)
        .ok_or_else(|| format!("ResourceARN must be valid and belong to a CloudWatch resource: {arn}"))
}

/// The `ResourceNotFoundException` body ("The named resource does not exist") an operation
/// taking a `ResourceARN` refuses an ARN this store holds no resource for with.
///
/// The resource is identified by the error's own `ResourceType` and `ResourceId` members, and
/// the refusal carries NO `Message`: this error class is answered by its code alone, so there
/// is no text to reproduce and inventing a sentence would put text on the wire the service
/// never sends — and "no text" is the member ABSENT rather than present and empty, so a client
/// testing whether a human-readable reason came with the refusal can tell one from the other.
/// Every operation that resolves a `ResourceARN` builds the body here, so they cannot
/// disagree about it.
pub fn unknown_taggable_resource(
    arn: &str,
    resource: TaggableResource<'_>,
) -> ResourceNotFoundException {
    ResourceNotFoundException {
        resource_type: Some(resource.kind.resource_type().to_string()),
        resource_id: Some(arn.to_string()),
        message: None,
    }
}

/// Apply one request's `tags` to a resource's tag set.
///
/// "If you specify a new tag key for the alarm, this tag is appended to the list of tags
/// associated with the alarm. If you specify a tag key that is already associated with the
/// alarm, the new tag value that you specify replaces the previous value for that tag."
/// (`TagResource`) — so a key already held keeps its position and takes the new value, and
/// a key not held is appended. A request naming one key twice leaves its last value, by the
/// same rule applied in order.
pub fn merge_tags(held: &mut Vec<Tag>, tags: &[Tag]) {
    for tag in tags {
        match held.iter_mut().find(|existing| existing.key == tag.key) {
            Some(existing) => existing.value = tag.value.clone(),
            None => held.push(tag.clone()),
        }
    }
}

/// Remove from a resource's tag set every tag whose key `keys` names, leaving the rest in
/// the order they were added. A key the resource does not carry removes nothing.
pub fn remove_tags(held: &mut Vec<Tag>, keys: &[String]) {
    held.retain(|tag| !keys.iter().any(|key| key == &tag.key));
}

/// The largest number of metric streams this in-memory store holds.
///
/// A capacity bound, not an AWS quota: the stream records live in this process's memory, so
/// their number has to be finite. `PutMetricStream` answers its modelled server fault rather
/// than growing without limit once it is reached; updating a stream that already exists adds
/// none, so it is unaffected.
pub const MAX_METRIC_STREAMS: usize = 10_000;

/// The largest number of dataset KMS-key associations this in-memory store holds.
///
/// A capacity bound, not an AWS quota: the default dataset is "implicit for every account in
/// every Region", so this map holds one entry per REGION a caller has associated a key in, and
/// the Region a request names is the caller's own. The records live in this process's memory,
/// so their number has to be finite: `AssociateDatasetKmsKey` answers its server fault rather
/// than growing without limit once the bound is reached, and replacing the key of a Region that
/// already carries one adds no entry.
pub const MAX_DATASET_KMS_KEYS: usize = 1_000;

/// How long an alarm history item is retained: CloudWatch keeps alarm history for 14 days.
pub const ALARM_HISTORY_RETENTION_SECS: f64 = 14.0 * 24.0 * 60.0 * 60.0;

/// The most evaluation passes over the composite alarms ONE call may run.
///
/// A composite alarm's rule can reference another composite alarm, so a state change
/// propagates one level of such a chain per pass. This bounds the work one request can ask
/// for: at most this many passes over the stored composite alarms, whatever chain a caller
/// has built. A chain deeper than the bound is not answered wrongly, only settled later —
/// each following call carries it one more level, and the evaluation is idempotent.
const MAX_COMPOSITE_EVALUATION_PASSES: usize = 8;

/// The most rule NODES one call may evaluate, across every composite alarm and every pass.
///
/// The pass bound alone does not bound the work: without this, one call's evaluation grows
/// with the composite alarms the store holds ([`MAX_ALARMS`]) times the nodes each rule may
/// carry, which a caller controls. This is the ceiling on that product, chosen three orders
/// of magnitude above what a realistic store needs (a thousand composite alarms whose rules
/// name a handful of children each settle in a few thousand nodes per pass). An evaluation
/// the budget stops stays DUE, so the next call carries it and the outcome is the same — only
/// later.
const MAX_COMPOSITE_EVALUATION_NODES: usize = 1_000_000;

/// `OK`, one of the three modelled `StateValue` values (`STATE_VALUE_VALUES`).
pub const ALARM_STATE_OK: &str = "OK";

/// `ALARM`, one of the three modelled `StateValue` values (`STATE_VALUE_VALUES`).
pub const ALARM_STATE_ALARM: &str = "ALARM";

/// `INSUFFICIENT_DATA`, one of the three modelled `StateValue` values
/// (`STATE_VALUE_VALUES`).
pub const ALARM_STATE_INSUFFICIENT_DATA: &str = "INSUFFICIENT_DATA";

/// The `StateReason` an alarm NOTHING has evaluated yet reports: "When this operation creates
/// an alarm, the alarm state is immediately set to INSUFFICIENT_DATA. The alarm is then
/// evaluated and its state is set appropriately." (`PutMetricAlarm`) — the service's own
/// constant for that un-evaluated seed state, recorded verbatim, so every alarm writer of
/// every kind seeds the state the same way and no evaluation has to word it.
pub const INITIAL_STATE_REASON: &str = "Unchecked: Initial alarm creation";

/// `MetricAlarm`, one of the modelled `AlarmType` values (`ALARM_TYPE_VALUES`): the kind of
/// alarm `PutMetricAlarm` creates, which is also the kind `DescribeAlarms` and
/// `DescribeAlarmHistory` report when a request names no `AlarmTypes`.
pub const ALARM_TYPE_METRIC: &str = "MetricAlarm";

/// `CompositeAlarm`, one of the modelled `AlarmType` values (`ALARM_TYPE_VALUES`): the kind
/// of alarm `PutCompositeAlarm` creates.
pub const ALARM_TYPE_COMPOSITE: &str = "CompositeAlarm";

/// `LogAlarm`, one of the modelled `AlarmType` values (`ALARM_TYPE_VALUES`): the kind of
/// alarm `PutLogAlarm` creates.
pub const ALARM_TYPE_LOG: &str = "LogAlarm";

/// The values `TreatMissingData` accepts: "Valid values are breaching, notBreaching, ignore,
/// and missing." (`smithy_query(query="doc",shape="PutLogAlarmInput",member="TreatMissingData")`)
/// — the member is a plain string in the model, so the value list is enforced here.
pub const TREAT_MISSING_DATA_VALUES: [&str; 4] = ["breaching", "notBreaching", "ignore", "missing"];

/// The options `EvaluateLowSampleCountPercentile` offers: "Valid Values: evaluate | ignore"
/// (`smithy_query(query="doc",shape="PutMetricAlarmInput",member="EvaluateLowSampleCountPercentile")`)
/// — the member is a plain string in the model (`@length 1..255`), so the set is enforced here,
/// and `ignore` is the one option that withholds a thinly sampled period's verdict
/// (`alarm_evaluation`'s own reading of the member).
pub const LOW_SAMPLE_COUNT_PERCENTILE_OPTIONS: [&str; 2] = ["evaluate", "ignore"];

/// `Alarm`, one of the modelled `ActionsSuppressedBy` values
/// (`ACTIONS_SUPPRESSED_BY_VALUES`): "When the value is `ALARM`, it means that the actions
/// are suppressed because the suppressor alarm is in `ALARM`" (`CompositeAlarm$ActionsSuppressedBy`).
pub const ACTIONS_SUPPRESSED_BY_ALARM: &str = "Alarm";

/// The modelled maximum length of `StateReasonData`: `CompositeAlarm$StateReasonData` and
/// `MetricAlarm$StateReasonData` both target `StateReasonData`, a string with
/// `@length 0..4000`.
pub const MAX_STATE_REASON_DATA_LEN: usize = 4000;

impl ComAmazonawsCloudwatchGraniteserviceversion20100801State {
    /// The tags the resource `resource` names carries, or `None` when this store holds no
    /// such resource.
    ///
    /// There is ONE tag set per resource: the tags live on the stored resource its writer
    /// created (`PutMetricAlarm`, `PutCompositeAlarm`, `PutLogAlarm`, `PutMetricStream`,
    /// `PutInsightRule`, `PutDashboard`), so a tag written at create time and one written
    /// afterwards are the same set, and deleting the resource takes its tags with it.
    pub fn resource_tags(&self, resource: &TaggableResource<'_>) -> Option<&[Tag]> {
        match resource.kind {
            // An alarm ARN does not say which KIND of alarm it names, and one name belongs
            // to at most one of the three stores, so all three answer for it.
            // An alarm is held under the Region its ARN names ([`AlarmKey`]), so the ARN of
            // one Region's alarm never reaches the alarm of that name in another.
            TaggableKind::Alarm => {
                let key = alarm_key(resource.region, resource.name);
                self.alarms
                    .get(&key)
                    .map(|stored| stored.tags.as_slice())
                    .or_else(|| {
                        self.composite_alarms
                            .get(&key)
                            .map(|stored| stored.tags.as_slice())
                    })
                    .or_else(|| {
                        self.log_alarms
                            .get(&key)
                            .map(|stored| stored.tags.as_slice())
                    })
            }
            TaggableKind::MetricStream => self
                .metric_streams
                .get(&metric_stream_key(resource.region, resource.name))
                .map(|stored| stored.tags.as_slice()),
            TaggableKind::InsightRule => self
                .insight_rules
                .get(resource.name)
                .map(|stored| stored.tags.as_slice()),
            // A dashboard ARN carries no Region (dashboards are global), which the shared
            // ARN parse and this store both already treat as part of the ARN rather than of
            // the key: the name is what `PutDashboard` keyed the dashboard on.
            TaggableKind::Dashboard => self
                .dashboards
                .get(resource.name)
                .map(|stored| stored.tags.as_slice()),
        }
    }

    /// The tag set of the resource `resource` names, to write through, or `None` when this
    /// store holds no such resource. The mutable half of [`Self::resource_tags`].
    pub fn resource_tags_mut(&mut self, resource: &TaggableResource<'_>) -> Option<&mut Vec<Tag>> {
        match resource.kind {
            TaggableKind::Alarm => {
                let key = alarm_key(resource.region, resource.name);
                if let Some(stored) = self.alarms.get_mut(&key) {
                    return Some(&mut stored.tags);
                }
                if let Some(stored) = self.composite_alarms.get_mut(&key) {
                    return Some(&mut stored.tags);
                }
                self.log_alarms
                    .get_mut(&key)
                    .map(|stored| &mut stored.tags)
            }
            TaggableKind::MetricStream => self
                .metric_streams
                .get_mut(&metric_stream_key(resource.region, resource.name))
                .map(|stored| &mut stored.tags),
            TaggableKind::InsightRule => self
                .insight_rules
                .get_mut(resource.name)
                .map(|stored| &mut stored.tags),
            TaggableKind::Dashboard => self
                .dashboards
                .get_mut(resource.name)
                .map(|stored| &mut stored.tags),
        }
    }

    /// Move the metric stream `name` of `region` into `state`, or do nothing when this store
    /// holds no such stream.
    ///
    /// "Starts the streaming of metrics for one or more of your metric streams."
    /// (`StartMetricStreams`) / "Stops the streaming of metrics for one or more of your metric
    /// streams." (`StopMetricStreams`) — a transition is a change to the stream, so it stamps
    /// `LastUpdateDate` ("The date that the configuration of this metric stream was most
    /// recently updated.", `GetMetricStreamOutput$LastUpdateDate`): an audit trail reading that
    /// member sees when the stream was last started or stopped. Asking for the state a stream
    /// is already in changes nothing, so it stamps nothing either.
    ///
    /// Both writers share it, so one rule decides what a transition leaves behind.
    pub fn set_metric_stream_state(
        &mut self,
        region: &str,
        name: &str,
        state: &str,
        now_secs: f64,
    ) {
        let Some(stored) = self.metric_streams.get_mut(&metric_stream_key(region, name)) else {
            return;
        };
        if stored.stream.state.as_deref() == Some(state) {
            return;
        }
        stored.stream.state = Some(state.to_string());
        stored.stream.last_update_date = Some(to_timestamp(now_secs));
    }

    /// Append `data` to the series `key` names, creating it when it does not exist.
    ///
    /// `Err(())` when the store already holds [`MAX_SERIES`] series and `key` names a new
    /// one; the caller turns that into its own modelled limit error. The series is trimmed
    /// to [`MAX_DATAPOINTS_PER_SERIES`], oldest first.
    pub fn append_datapoints(
        &mut self,
        key: MetricKey,
        data: Vec<StoredDatum>,
    ) -> Result<(), AtCapacity> {
        let at_capacity = self.metrics.len() >= MAX_SERIES;
        let series = match self.metrics.entry(key) {
            std::collections::hash_map::Entry::Occupied(series) => series.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                if at_capacity {
                    return Err(AtCapacity);
                }
                slot.insert(Vec::new())
            }
        };
        series.extend(data);
        if series.len() > MAX_DATAPOINTS_PER_SERIES {
            series.drain(..series.len() - MAX_DATAPOINTS_PER_SERIES);
        }
        Ok(())
    }

    /// Store one count this SERVICE publishes about ITSELF into the series `key` names:
    /// `count` observations of 1, stamped `now_secs`.
    ///
    /// The telemetry the service meters itself with lives in the reserved namespaces no caller
    /// may publish into (`crate::ops::put_metric_data` refuses the reserved prefix), and every
    /// such count has the same shape: a `Sum` over a window is how much that window held, a
    /// `SampleCount` is the same number and an `Average` is 1, published as the bare number the
    /// unit value for "no unit" ([`UNIT_NONE`]) states. Its two publishers — the API call count
    /// ([`usage`]) and a metric stream's own update counters
    /// ([`metric_stream_export::metering`]) — share this one seam so they cannot disagree about
    /// what a counted event is.
    ///
    /// The datapoints are what an alarm over the series grades, so storing one makes the
    /// evaluation of an alarm watching it due, exactly as an ingested datapoint does
    /// ([`Self::make_alarms_due`]). A store already holding its full complement of series drops
    /// the count rather than failing the thing it is about: self-metering is published off the
    /// answer, so it cannot be what refuses a call or withholds a record.
    pub fn append_self_metered_count(&mut self, key: MetricKey, count: f64, now_secs: f64) {
        if !count.is_finite() || count <= 0.0 {
            return;
        }
        self.store_self_metered(
            key,
            StoredDatum {
                timestamp_secs: now_secs,
                sample_count: count,
                sum: count,
                minimum: 1.0,
                maximum: 1.0,
                unit: None,
                storage_resolution: SELF_METERED_STORAGE_RESOLUTION,
            },
            now_secs,
        );
    }

    /// Store one RATIO this service publishes about itself into the series `key` names: ONE
    /// observation of `ratio`, stamped `now_secs`.
    ///
    /// The counterpart of [`Self::append_self_metered_count`] for a series whose datapoints are
    /// not tallies but shares of one measured event — the fraction of a batch of work that
    /// failed, say — so a `Maximum` over a window is the worst share that window saw and an
    /// `Average` is the mean share over the events it held. ZERO is a measurement like any
    /// other here: an event that failed none of its work observed a share of nothing, which is
    /// what tells a healthy publisher from one that has published nothing at all.
    ///
    /// Everything else is [`Self::append_self_metered_count`]'s: the reserved namespaces no
    /// caller may publish into, the unit a bare number carries ([`UNIT_NONE`]), and the
    /// evaluation of an alarm over the series becoming due because a datapoint arrived in it.
    pub fn append_self_metered_ratio(&mut self, key: MetricKey, ratio: f64, now_secs: f64) {
        if !ratio.is_finite() || ratio < 0.0 {
            return;
        }
        self.store_self_metered(
            key,
            StoredDatum {
                timestamp_secs: now_secs,
                sample_count: 1.0,
                sum: ratio,
                minimum: ratio,
                maximum: ratio,
                unit: None,
                storage_resolution: SELF_METERED_STORAGE_RESOLUTION,
            },
            now_secs,
        );
    }

    /// Store one datapoint of the telemetry this service publishes about itself, and make the
    /// alarms watching that series due — the one write both self-metering seams above make, so
    /// a count and a ratio cannot be stored or watched differently.
    fn store_self_metered(&mut self, key: MetricKey, datum: StoredDatum, now_secs: f64) {
        let watched = key.clone();
        if self.append_datapoints(key, vec![datum]).is_err() {
            return;
        }
        self.make_alarms_due(
            &[WrittenSeries {
                key: watched,
                units: vec![UNIT_NONE.to_string()],
            }],
            now_secs,
        );
    }

    /// Record an alarm history item, read back by `DescribeAlarmHistory`.
    ///
    /// The history is bounded on every append: THIS alarm's items past the retention window
    /// are dropped and what remains for it is trimmed to [`MAX_HISTORY_ITEMS_PER_ALARM`],
    /// oldest first, while the store-wide sweep stays on the read path
    /// ([`Self::expire_history`]) so one append never re-scans every retained item.
    ///
    /// The history is the history of ONE Region's alarm ([`AlarmKey`]): `key` names the Region
    /// the alarm lives in beside its name, so two Regions' alarms of one name keep two
    /// histories.
    pub fn record_history(&mut self, key: &AlarmKey, now_secs: f64, item: AlarmHistoryItem) {
        // A history for an alarm this store holds none for yet needs a slot, so make one by
        // evicting the least recently written history when the store is already full.
        while !self.alarm_history.contains_key(key)
            && self.alarm_history.len() >= MAX_ALARM_HISTORIES
            && self.evict_oldest_history()
        {}
        let sequence = self.next_history_sequence;
        self.next_history_sequence = sequence.wrapping_add(1);
        let history = self
            .alarm_history
            .entry(key.clone())
            .or_default();
        history.retain(|stored| within_retention(stored, now_secs));
        history.push(StoredHistoryItem { sequence, item });
        if history.len() > MAX_HISTORY_ITEMS_PER_ALARM {
            history.drain(..history.len() - MAX_HISTORY_ITEMS_PER_ALARM);
        }
    }

    /// Drop the history whose newest item is the oldest, reporting whether one was dropped.
    ///
    /// The capacity valve behind [`MAX_ALARM_HISTORIES`]: retention alone cannot bound the
    /// NUMBER of histories, because a history is retained for its full window even after its
    /// alarm is deleted.
    fn evict_oldest_history(&mut self) -> bool {
        let stalest = self
            .alarm_history
            .iter()
            .min_by(|left, right| newest_sequence(left.1).cmp(&newest_sequence(right.1)))
            .map(|(alarm_name, _)| alarm_name.clone());
        stalest.is_some_and(|alarm_name| self.alarm_history.remove(&alarm_name).is_some())
    }

    /// Drop every history item older than [`ALARM_HISTORY_RETENTION_SECS`], and every alarm
    /// whose history is empty once they are gone.
    ///
    /// This is an expiry the CLOCK already made due: an item 14 days old has aged out at
    /// this instant whether or not anybody called, which is why a reporting operation may
    /// materialise it. History outlives its alarm (`DescribeAlarmHistory`: "CloudWatch
    /// retains the history of an alarm even if you delete the alarm"), so retention is the
    /// only thing that ever removes it.
    pub fn expire_history(&mut self, now_secs: f64) {
        self.alarm_history.retain(|_, history| {
            history.retain(|stored| within_retention(stored, now_secs));
            !history.is_empty()
        });
    }

    /// Make every metric alarm watching one of `keys` DUE for evaluation at `now_secs`.
    ///
    /// An alarm's evaluation is owed from the arrival of the data it grades: the datapoints are
    /// what the alarm is evaluated FROM, so the write that stores a datapoint of a series an
    /// alarm watches is what makes that alarm's evaluation due — a span later
    /// ([`alarm_evaluation::EVALUATION_DELAY_SECS`], as for every transition the clock owes),
    /// so a caller reading straight after the write still sees the state the alarm had, and
    /// the clock the write starts materialises the transition and delivers the actions it fires
    /// without waiting for whatever call happens to read the alarm next. Nothing else is
    /// pulled forward: an alarm whose series this write did not touch keeps the instant it
    /// carries.
    ///
    /// A state `SetAlarmState` forced is NOT cut short by it: a force stands for its own span
    /// ([`alarm_evaluation::forced_state_span_secs`]) whatever the series holds, so the
    /// evaluation that takes it back is never brought forward of the instant the force stands
    /// until ([`StoredAlarm::forced_state_until_secs`]) — a forced state an arriving datapoint
    /// could reclaim at once would be a state nothing could read, neither the caller that
    /// forced it nor the composite alarm whose rule is evaluated over it.
    ///
    /// An alarm is matched on the datapoints it would GRADE: the series it names — namespace,
    /// metric name and dimension set, the identity its own evaluation reads, or the identities
    /// its `Metrics` queries name — and the unit each of them selects ("If you specify a unit,
    /// the operation returns only data that was collected with that unit specified"), so a
    /// datapoint of another series, or of a unit this alarm does not grade, makes it no more
    /// due than one nobody published.
    pub fn make_alarms_due(&mut self, written: &[WrittenSeries], now_secs: f64) {
        if written.is_empty() {
            return;
        }
        let due = now_secs + alarm_evaluation::EVALUATION_DELAY_SECS;
        for stored in self.alarms.values_mut() {
            let watched = alarm_evaluation::watched_series_set(&stored.alarm);
            let grades = written.iter().any(|series| {
                watched.iter().any(|(key, selector)| {
                    series.key == *key
                        && series.units.iter().any(|unit| {
                            alarm_evaluation::grades_unit(selector.as_deref(), unit)
                        })
                })
            });
            // A Metrics Insights query names no series: it SELECTS them out of the store, so a
            // datapoint of any series its query selects is a datapoint such an alarm would grade
            // — and it names no unit, so every unit of that series counts.
            let selects = || {
                alarm_evaluation::watched_insights_query(&stored.alarm).is_some_and(|query| {
                    written.iter().any(|series| query.selects(&series.key))
                })
            };
            if grades || selects() {
                stored.evaluation_due_secs = stored
                    .evaluation_due_secs
                    .min(due)
                    .max(stored.forced_state_until_secs);
            }
        }
    }

    /// Make every COMPOSITE alarm whose rule reads the alarm `name` DUE for evaluation at
    /// `now_secs`.
    ///
    /// A composite alarm's state is its rule over the states of the alarms the rule names — a
    /// value DERIVED from them rather than a transition a clock owes — and it "is evaluated
    /// continuously" from them, so its evaluation is owed from the moment one of those states
    /// changes rather than a span after it: the call that materialised the child's transition
    /// materialises the parent's too and delivers the actions it fires. A composite alarm no
    /// rule input touched keeps the instant it carries.
    ///
    /// A rule reads only alarms of its own Region, so only the composite alarms of the Region
    /// `key` names are made due.
    pub fn make_parents_due(&mut self, key: &AlarmKey, now_secs: f64) {
        for (parent, stored) in &mut self.composite_alarms {
            if parent.region == key.region
                && stored.child_names.iter().any(|child| *child == key.name)
            {
                stored.evaluation_due_secs = stored.evaluation_due_secs.min(now_secs);
            }
        }
    }

    /// The kind of alarm `name` already names, as one of the modelled `AlarmType` values;
    /// `None` when no alarm of that name exists.
    ///
    /// "This name must be unique within the Amazon Web Services account and Region."
    /// (`PutLogAlarmInput$AlarmName`, and the same sentence on the other alarm writers) \u2014 one
    /// name names ONE alarm whatever kind it is, so every writer asks this before it stores an
    /// alarm and refuses a name another kind already holds.
    ///
    /// The name is unique within ONE Region, so `key` names the Region it is asked about.
    pub fn alarm_kind(&self, key: &AlarmKey) -> Option<&'static str> {
        if self.alarms.contains_key(key) {
            Some(ALARM_TYPE_METRIC)
        } else if self.composite_alarms.contains_key(key) {
            Some(ALARM_TYPE_COMPOSITE)
        } else if self.log_alarms.contains_key(key) {
            Some(ALARM_TYPE_LOG)
        } else {
            None
        }
    }

    /// How many alarms this store holds in `region`, counting every kind.
    ///
    /// "The quota for alarms for this customer has already been reached."
    /// (`LimitExceededFault`) \u2014 CloudWatch's alarm quota is per Region per account over every
    /// kind of alarm, so the count every writer checks against [`MAX_ALARMS`] is this one.
    pub fn alarm_count(&self, region: &str) -> usize {
        let in_region = |key: &AlarmKey| key.region == region;
        self.alarms.keys().filter(|key| in_region(key)).count()
            + self.composite_alarms.keys().filter(|key| in_region(key)).count()
            + self.log_alarms.keys().filter(|key| in_region(key)).count()
    }

    /// How many of the metric alarms this store holds watch a Metrics Insights QUERY.
    ///
    /// Such an alarm is quota'd separately from alarms as a whole: a Metrics Insights alarm
    /// re-runs a query over the whole metric catalogue each time it is evaluated, where an
    /// ordinary alarm reads one series, so CloudWatch publishes its own ceiling for them
    /// ([`MAX_METRICS_INSIGHTS_ALARMS`]). An alarm is one of them when any query of its
    /// `Metrics` array carries an Insights query as its expression
    /// ([`metric_math::is_metrics_insights_query`]) — the same reading of that member the
    /// evaluation uses, so an alarm counted here is one evaluated as an Insights alarm.
    ///
    /// Counted in ONE Region, `region`: the quota is per Region per account.
    pub fn metrics_insights_alarm_count(&self, region: &str) -> usize {
        self.alarms
            .iter()
            .filter(|(key, stored)| {
                key.region == region && watches_a_metrics_insights_query(&stored.alarm)
            })
            .count()
    }

    /// The current `StateValue` of the alarm a rule reference names, whichever kind of alarm
    /// it is; `None` when the store holds no alarm of that name.
    ///
    /// "The alarms specified in a composite alarm's rule expression can include metric alarms
    /// and other composite alarms." (`PutCompositeAlarm`), so both stores are consulted — in
    /// `region`, the Region the reading rule (or caller) lives in: a reference resolves to an
    /// alarm of that Region only.
    pub fn alarm_state_value(&self, region: &str, reference: &str) -> Option<String> {
        let key = alarm_key(region, alarm_rule_reference_name(reference));
        self.alarms
            .get(&key)
            .and_then(|stored| stored.alarm.state_value.clone())
            .or_else(|| {
                self.composite_alarms
                    .get(&key)
                    .and_then(|stored| stored.alarm.state_value.clone())
            })
    }

    /// The current `StateValue` of the alarm `reference` names for a component of ANOTHER
    /// service: an alarm ARN is read in the Region it names, and a bare name in `region`, the
    /// Region the asking component's resource lives in ([`alarm_reference_key`]). `None` when no
    /// alarm of that Region carries the name.
    pub fn referenced_alarm_state_value(&self, region: &str, reference: &str) -> Option<String> {
        let key = alarm_reference_key(region, reference);
        self.alarm_state_value(&key.region, &key.name)
    }

    /// Each alarm one composite-alarm rule references, in the order the rule names them: which
    /// alarm it is, the state it is in and when it moved there — everything the parent's
    /// explanation of its own state, and the notification its transition publishes, report
    /// about its children.
    ///
    /// Takes the resolved child names ([`StoredCompositeAlarm::child_names`]) rather than the
    /// rule, so a caller on a hot path never re-walks the rule to obtain them.
    ///
    /// The stores consulted are the ones the rule itself reads
    /// ([`Self::alarm_state_value`]), so a child reported here is always an alarm the rule
    /// evaluated over. A name the rule references and no alarm answers to is reported with
    /// nothing filled in: the rule read no state for it.
    ///
    /// The children are resolved in `region`, the Region of the rule that names them.
    pub fn child_alarm_states(&self, region: &str, names: &[String]) -> Vec<ChildAlarmState> {
        names
            .iter()
            .map(|reference| {
                let name = alarm_rule_reference_name(reference);
                let key = alarm_key(region, name);
                if let Some(stored) = self.alarms.get(&key) {
                    return ChildAlarmState::of(
                        name,
                        stored.alarm.alarm_arn.as_deref(),
                        stored.alarm.state_value.as_deref(),
                        stored.alarm.state_transitioned_timestamp.as_ref(),
                    );
                }
                match self.composite_alarms.get(&key) {
                    Some(stored) => ChildAlarmState::of(
                        name,
                        stored.alarm.alarm_arn.as_deref(),
                        stored.alarm.state_value.as_deref(),
                        stored.alarm.state_transitioned_timestamp.as_ref(),
                    ),
                    None => ChildAlarmState::of(name, None, None, None),
                }
            })
            .collect()
    }

    /// The alarms one composite alarm's rule references: "These are the metric alarms and
    /// composite alarms referenced in the AlarmRule field of the composite alarm"
    /// (`DescribeAlarmsInput$ChildrenOfAlarmName`). Empty for an alarm this store does not
    /// hold as a composite alarm.
    pub fn composite_alarm_children(&self, key: &AlarmKey) -> Vec<String> {
        self.composite_alarms
            .get(key)
            .map(|stored| stored.child_names.clone())
            .unwrap_or_default()
    }

    /// How long the alarms `names` need to reach a VERDICT about data published now, in
    /// seconds: the LONGEST such span among the alarms this store really holds under those
    /// names, or `None` when it holds none of them under any name — an alarm no store holds
    /// reaches no verdict at all, so there is no span to wait for.
    ///
    /// One alarm's own span is its evaluation's ([`alarm_evaluation::verdict_span_secs`]). A
    /// COMPOSITE alarm has no series and no period of its own: its state is computed from the
    /// alarms its rule references ("The alarms specified in a composite alarm's rule expression
    /// can include metric alarms and other composite alarms", `PutCompositeAlarm`), so the span
    /// it needs is the longest span of the metric alarms the rule reaches, followed through the
    /// same children every other reader of a rule resolves ([`Self::child_alarm_states`]). Each
    /// name is visited at most once, so a rule that references a composite alarm in a circle is
    /// left after its first visit.
    ///
    /// Read by a component of another service that has to WAIT for one of these alarms to speak
    /// about a change it is watching. The alarms are resolved in `region`, the Region that
    /// component's resource lives in.
    #[must_use]
    pub fn alarms_verdict_span_secs(&self, region: &str, names: &[String]) -> Option<f64> {
        let mut pending: Vec<String> = names
            .iter()
            .map(|reference| alarm_rule_reference_name(reference).to_string())
            .collect();
        let mut visited: Vec<String> = Vec::with_capacity(pending.len());
        let mut longest: Option<f64> = None;
        while let Some(name) = pending.pop() {
            if visited.contains(&name) {
                continue;
            }
            visited.push(name.clone());
            let key = alarm_key(region, &name);
            if let Some(stored) = self.alarms.get(&key) {
                if let Some(span) = alarm_evaluation::verdict_span_secs(&stored.alarm) {
                    longest = Some(longest.map_or(span, |held: f64| held.max(span)));
                }
                continue;
            }
            pending.extend(
                self.composite_alarm_children(&key)
                    .iter()
                    .map(|reference| alarm_rule_reference_name(reference).to_string()),
            );
        }
        longest
    }

    /// The composite alarms whose rule references `name`: "These are the composite alarms
    /// that have AlarmRule parameters that reference the alarm named in ParentsOfAlarmName"
    /// (`DescribeAlarmsInput$ParentsOfAlarmName`) — the alarm itself is never among them, and
    /// neither is a composite alarm of another Region than the one `key` names.
    pub fn composite_alarm_parents(&self, key: &AlarmKey) -> Vec<String> {
        let mut parents: Vec<String> = self
            .composite_alarms
            .iter()
            .filter(|(parent, stored)| {
                parent.region == key.region
                    && parent.name != key.name
                    && stored.child_names.iter().any(|child| *child == key.name)
            })
            .map(|(parent, _)| parent.name.clone())
            .collect();
        parents.sort();
        parents
    }

    /// The composite alarms whose CONFIGURATION references `name`: the ones whose `AlarmRule`
    /// names it ([`Self::composite_alarm_parents`]) and the ones that use it as their
    /// `ActionsSuppressor` ("The actions suppressor alarm is specified by its ARN or name" —
    /// `CompositeAlarm$ActionsSuppressor`, so either form resolves to the name the store keys
    /// on). The alarm itself is never among them, and the list is ordered and without repeats.
    ///
    /// This is every reference that would dangle if the alarm named went away.
    pub fn composite_alarm_referrers(&self, key: &AlarmKey) -> Vec<String> {
        let mut referrers = self.composite_alarm_parents(key);
        referrers.extend(
            self.composite_alarms
                .iter()
                .filter(|(parent, stored)| {
                    parent.region == key.region
                        && parent.name != key.name
                        && stored.alarm.actions_suppressor.as_deref().is_some_and(
                            |suppressor| alarm_rule_reference_name(suppressor) == key.name,
                        )
                })
                .map(|(parent, _)| parent.name.clone()),
        );
        referrers.sort();
        referrers.dedup();
        referrers
    }

    /// Materialise the anomaly-detector training the clock has already made due.
    ///
    /// A detector's `StateValue` is not a value a caller writes: a model is created pending
    /// training and reports a trained state once its training is done, so the transition is
    /// the CLOCK's. It becomes due [`TRAINING_DELAY_SECS`] after the write that stored the
    /// model, and from then on the state depends only on what the store holds — so whichever
    /// call materialises it, every later caller sees the same thing.
    pub fn settle_anomaly_detector_training(&mut self, now_secs: f64) {
        let settled: Vec<(String, String)> = self
            .anomaly_detectors
            .iter()
            .filter(|(_, stored)| {
                stored.detector.state_value.as_deref() == Some(ANOMALY_DETECTOR_PENDING_TRAINING)
                    && stored.trained_due_secs <= now_secs
            })
            .map(|(id, stored)| (id.clone(), self.trained_state_of(&stored.detector)))
            .collect();
        for (id, state_value) in settled {
            if let Some(stored) = self.anomaly_detectors.get_mut(&id) {
                stored.detector.state_value = Some(state_value);
            }
        }
    }

    /// What a model reports once its training is done: `TRAINED` when the series it watches
    /// has published data for the model to learn from, and `TRAINED_INSUFFICIENT_DATA` when it
    /// has not — a model trained on no datapoint has nothing to expect a value by.
    fn trained_state_of(&self, detector: &AnomalyDetector) -> String {
        let trained_on_data = match (
            detector.single_metric_anomaly_detector.as_ref(),
            detector.metric_math_anomaly_detector.as_ref(),
        ) {
            (Some(single), _) => self.has_datapoints(
                single.namespace.as_deref().unwrap_or_default(),
                single.metric_name.as_deref().unwrap_or_default(),
                single.dimensions.as_deref(),
            ),
            // A metric-math model is trained on the series its expression returns, which is
            // computed from the metrics its queries retrieve: data in any of them is data the
            // expression has to train on.
            (None, Some(math)) => math
                .metric_data_queries
                .iter()
                .flatten()
                .filter_map(|query| query.metric_stat.as_ref())
                .any(|stat| {
                    self.has_datapoints(
                        stat.metric.namespace.as_deref().unwrap_or_default(),
                        stat.metric.metric_name.as_deref().unwrap_or_default(),
                        stat.metric.dimensions.as_deref(),
                    )
                }),
            (None, None) => false,
        };
        if trained_on_data {
            ANOMALY_DETECTOR_TRAINED.to_string()
        } else {
            ANOMALY_DETECTOR_TRAINED_INSUFFICIENT_DATA.to_string()
        }
    }

    /// Whether this store holds any datapoint for one metric, named the way a request names
    /// it: the dimension set is normalised, because the dimensions are part of the series'
    /// identity ([`MetricKey`]).
    fn has_datapoints(
        &self,
        namespace: &str,
        metric_name: &str,
        dimensions: Option<&[Dimension]>,
    ) -> bool {
        let key = MetricKey {
            namespace: namespace.to_string(),
            metric_name: metric_name.to_string(),
            dimensions: dimension_set(dimensions),
        };
        self.metrics
            .get(&key)
            .is_some_and(|data| !data.is_empty())
    }

}

/// One child of a composite alarm's rule, as the parent's explanation of its own state and
/// the notification its transition publishes report it.
#[derive(Debug, Clone)]
pub struct ChildAlarmState {
    /// The child's name, as the rule resolved it.
    pub name: String,
    /// The ARN `DescribeAlarms` reports for the child, when the store holds the child at all.
    pub arn: Option<String>,
    /// The state the child is in, when the rule read one for it.
    pub state_value: Option<String>,
    /// When the child moved to that state, in epoch seconds, when it has ever moved.
    pub transitioned_secs: Option<f64>,
}

impl ChildAlarmState {
    /// One child as the stores hold it.
    fn of(
        name: &str,
        arn: Option<&str>,
        state_value: Option<&str>,
        transitioned: Option<&::aws_smithy_types::DateTime>,
    ) -> Self {
        Self {
            name: name.to_string(),
            arn: arn.map(ToString::to_string),
            state_value: state_value.map(ToString::to_string),
            transitioned_secs: transitioned.map(from_timestamp),
        }
    }

    /// How an explanation names this child: the ARN `DescribeAlarms` reports for it, or its
    /// name when the store holds no ARN for it.
    #[must_use]
    pub fn identity(&self) -> &str {
        self.arn.as_deref().unwrap_or(&self.name)
    }
}

/// The child of a composite alarm's rule whose own transition is the MOST RECENT one: the
/// child a change in the parent's state is attributed to.
///
/// A composite alarm's state changes because one of the alarms its rule reads changed state,
/// so the explanation of that change names THAT alarm, the state it moved to and when it moved
/// there. The most recent transition among the rule's inputs is the one that made the rule's
/// value what it now is: every earlier one was already accounted for by the state the parent
/// held before. Two children that transitioned in the very same instant are
/// indistinguishable, and the last in rule order is named.
///
/// `None` when no child of the rule still exists, or none of them has ever transitioned.
fn latest_child_transition(children: &[ChildAlarmState]) -> Option<&ChildAlarmState> {
    children
        .iter()
        .filter(|child| child.state_value.is_some())
        .max_by(|left, right| {
            left.transitioned_secs
                .unwrap_or(f64::NEG_INFINITY)
                .total_cmp(&right.transitioned_secs.unwrap_or(f64::NEG_INFINITY))
        })
        .filter(|child| child.transitioned_secs.is_some())
}

/// The reason a composite alarm reports for the state its rule evaluation put it in: the child
/// transition the change is attributed to ([`latest_child_transition`]), and what the rule made
/// of it.
///
/// A rule whose children have all been deleted still has an outcome, and the reason then
/// reports the outcome alone: there is no transition to attribute it to.
///
/// Inside the modelled `@length 0..1023` of `StateReason`: the only variable part is the
/// child's identity, and an alarm ARN this service minted is bounded by the alarm name's own
/// `@length 1..255`.
fn composite_state_reason(
    trigger: Option<&ChildAlarmState>,
    evaluated: bool,
    state: &str,
) -> String {
    let outcome = if evaluated { "TRUE" } else { "FALSE" };
    let Some(trigger) = trigger else {
        return format!(
            "The composite alarm's rule evaluated to {outcome}, so the alarm is in {state} state"
        );
    };
    let at = trigger
        .transitioned_secs
        .and_then(rfc3339)
        .map_or_else(String::new, |at| format!(" at {at}"));
    format!(
        "{} transitioned to {}{at} and the composite alarm's rule evaluated to {outcome}, so \
         the alarm is in {state} state",
        trigger.identity(),
        trigger.state_value.as_deref().unwrap_or_default()
    )
}

/// The JSON `StateReasonData` of a composite alarm's evaluated state: the alarms its rule
/// references and the state each one was in when the rule was evaluated.
///
/// "An explanation for the alarm state, in JSON format."
/// (`CompositeAlarm$StateReasonData`) — the alarms whose states the rule reacted to, each
/// named by its ARN and carrying the state it is in and when it moved there, so a consumer can
/// see WHICH child put the parent where it is rather than only that the rule was true. A child
/// the rule read no state for is left out: it triggered nothing.
///
/// Bounded by [`MAX_STATE_REASON_DATA_LEN`] — a document is JSON, so it can never be truncated
/// to fit: the children are dropped instead when a rule references more of them than the bound
/// holds.
fn composite_state_reason_data(children: &[ChildAlarmState]) -> String {
    let mut document = Map::new();
    document.insert("version".to_string(), Value::from(HISTORY_DATA_VERSION));
    let triggering: Vec<Value> = children
        .iter()
        .filter(|child| child.state_value.is_some())
        .map(|child| {
            let mut state = Map::new();
            insert_member(&mut state, "value", json_text(&child.state_value));
            insert_member(
                &mut state,
                "timestamp",
                child
                    .transitioned_secs
                    .and_then(document_instant)
                    .map(Value::from),
            );
            let mut entry = Map::new();
            entry.insert("arn".to_string(), Value::from(child.identity()));
            entry.insert("state".to_string(), Value::Object(state));
            Value::Object(entry)
        })
        .collect();
    let mut full = document.clone();
    full.insert("triggeringAlarms".to_string(), Value::Array(triggering));
    let rendered = Value::Object(full).to_string();
    if rendered.len() <= MAX_STATE_REASON_DATA_LEN {
        return rendered;
    }
    Value::Object(document).to_string()
}

/// Whether one stored history item is still inside [`ALARM_HISTORY_RETENTION_SECS`] at
/// `now_secs`. An item carrying no time stamp has no age to age out of.
fn within_retention(stored: &StoredHistoryItem, now_secs: f64) -> bool {
    stored
        .item
        .timestamp
        .as_ref()
        .is_none_or(|stamp| now_secs - from_timestamp(stamp) <= ALARM_HISTORY_RETENTION_SECS)
}

/// The sequence number of the most recently recorded item in one alarm's history; `0` for an
/// empty history, which sorts it first for eviction.
fn newest_sequence(history: &[StoredHistoryItem]) -> u64 {
    history.last().map_or(0, |stored| stored.sequence)
}

/// The store cannot hold another resource of this kind; the caller answers with its own
/// modelled limit error.
#[derive(Debug, Clone, Copy)]
pub struct AtCapacity;

// ---------------------------------------------------------------------------
// Composite alarm rules (`CompositeAlarm$AlarmRule`)
// ---------------------------------------------------------------------------
//
// "An expression that specifies which other alarms are to be evaluated to determine this
// composite alarm's state. … You can use operators (AND, OR and NOT) to combine multiple
// functions in a single expression. You can use parenthesis to logically group the functions
// in your expression. You can use either alarm names or ARNs to reference the other alarms
// that are to be evaluated. Functions can include the following: ALARM("alarm-name or
// alarm-ARN") is TRUE if the named alarm is in ALARM state. OK(…) … INSUFFICIENT_DATA(…) …
// TRUE always evaluates to TRUE. FALSE always evaluates to FALSE. … Alarm names specified in
// AlarmRule can be surrounded with double-quotes ("), but do not have to be."
// (`smithy_query(query="doc",shape="PutCompositeAlarmInput",member="AlarmRule")`)
//
// That grammar is CloudWatch's own — no published parser crate reads it — so it is parsed
// here, ONCE, and shared by the writer that validates a rule and the evaluation that computes
// a composite alarm's state from it. Operator precedence is the conventional one the
// documented examples rely on: NOT binds tightest, then AND, then OR.
//
// A rule is CALLER-SUPPLIED text, and both the parse and every later walk of the parsed tree
// (evaluation, the reference walk, the tree's own drop) descend with the tree, so the parser
// is bounded in THREE ways before any of that recursion can grow with a request:
//
// * LENGTH — [`MAX_ALARM_RULE_LEN`], the modelled `@length` of `AlarmRule`, re-checked here
//   so the bound holds however the parser is reached.
// * NESTING — [`MAX_RULE_NESTING_DEPTH`], the depth the PARSE descends to, counted as it
//   descends: one level per `(` and one per `NOT`, the only two sites that recurse.
// * NODES — [`MAX_RULE_NODES`], the number of functions and operators one rule may carry,
//   counted as the tree is built. A chain of `OR`s parses iteratively but builds a tree as
//   deep as the chain is long, so this is what bounds the depth of every walk of the tree.
//
// Each bound is refused as the same 400 `ValidationError` a malformed rule is refused with,
// so no rule that could overflow a thread's stack is ever parsed, stored or evaluated.

/// The longest `AlarmRule` this service parses: the modelled `@length 1..10240` of
/// `PutCompositeAlarmInput$AlarmRule`
/// (`smithy_query(query="shape",shape="PutCompositeAlarmInput")`).
///
/// The boundary validator refuses a longer one before a handler runs; it is re-checked in
/// [`parse_alarm_rule`] so the bound holds for every caller of the parser, and because it is
/// what makes the two structural bounds below reachable in one pass over the text.
pub const MAX_ALARM_RULE_LEN: usize = 10_240;
