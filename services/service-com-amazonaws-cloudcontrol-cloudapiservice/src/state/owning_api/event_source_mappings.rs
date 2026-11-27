// SPDX-License-Identifier: CC0-1.0

//! `AWS::Lambda::EventSourceMapping`, as it lives in the AWS Lambda service itself.
//!
//! A mapping is not a record of this service: `lambda:CreateEventSourceMapping` creates it,
//! `lambda:GetEventSourceMapping` reports it, `lambda:UpdateEventSourceMapping` changes it and
//! `lambda:DeleteEventSourceMapping` removes it — and AWS Lambda reports a lifecycle of its own
//! for each of those calls (`Creating`, `Updating`, `Enabling`, `Disabling`, `Deleting`), which
//! is what a request of this service follows ([`progress`]). Every answer here is therefore a
//! call on THAT service's own API, dispatched in process ([`super::functions::in_process_lambda`])
//! rather than a write into a store of this one: a mapping any API created is one this service
//! resolves, and a mapping that service no longer holds is one it reports as not found.
//!
//! ## The resource model
//!
//! Catalog source: the `AWS::Lambda::EventSourceMapping` resource provider schema's
//! `properties`, whose `primaryIdentifier` is `/properties/Id` — the UUID AWS Lambda assigns
//! the mapping — and whose `readOnlyProperties` are that identifier and the
//! `EventSourceMappingArn` it publishes ([`crate::state::read_only_properties`] holds them).
//!
//! The model a read reports is what `GetEventSourceMapping` answers under those property
//! names, with the mapping's tags (`ListTags`) beside it. Two of them are not the member of
//! the same name:
//!
//! * `FunctionName` is the function's ARN. The read reports the function the mapping invokes
//!   as `FunctionArn`, and that is the value the type's read handler reports for the property,
//!   whichever form of the name the create stated.
//! * `Enabled` is the mapping's STATE read as a switch: AWS Lambda reports no member of that
//!   name, and a mapping that is `Disabled` (or `Disabling`) is one whose polling is paused.
//!
//! The source-specific configuration of Amazon MSK, self-managed Apache Kafka, Amazon MQ and
//! Amazon DocumentDB sources, and the metrics, logging and provisioned-poller settings, are
//! properties this handler neither reports nor applies ([`NOT_APPLIED`]): a model may carry
//! one only with the value a read of the mapping reports — which, for each of them, is none —
//! so asking for one is refused rather than accepted and dropped.
//!
//! ## What a refusal carries
//!
//! A call AWS Lambda refused is reported as that service's own verdict ([`refusal_of`]): the
//! error code it named decides the `HandlerErrorCode` the resource operation request fails
//! with, and the message it worded is the diagnostic. Nothing here re-words it.

use ::std::collections::{BTreeMap, HashMap};

use ::serde_json::{Map, Value};

use super::{
    answered_error, count, flag, tag_entries, text, text_list, Progress, Refusal,
    MAX_OWNING_PAGES, TAGS, TAG_KEY, TAG_VALUE,
};

/// The `TypeName` this module stands behind.
pub const TYPE_NAME: &str = "AWS::Lambda::EventSourceMapping";

/// The property that carries the type's primary identifier, which its schema's
/// `primaryIdentifier` points at (`/properties/Id`): the UUID AWS Lambda assigns the mapping.
pub const IDENTIFIER_PROPERTY: &str = "Id";

/// The ARN AWS Lambda publishes for the mapping, the type's other read-only property.
const EVENT_SOURCE_MAPPING_ARN: &str = "EventSourceMappingArn";

/// The function the mapping invokes — the one property the type's schema declares `required`.
const FUNCTION_NAME: &str = "FunctionName";

/// The remaining properties of the type's schema this handler reads and applies, each a
/// member of the AWS Lambda calls that create and change a mapping.
const BATCH_SIZE: &str = "BatchSize";
const BISECT_BATCH_ON_FUNCTION_ERROR: &str = "BisectBatchOnFunctionError";
const DESTINATION_CONFIG: &str = "DestinationConfig";
const ENABLED: &str = "Enabled";
const EVENT_SOURCE_ARN: &str = "EventSourceArn";
const FILTER_CRITERIA: &str = "FilterCriteria";
const FUNCTION_RESPONSE_TYPES: &str = "FunctionResponseTypes";
const KMS_KEY_ARN: &str = "KmsKeyArn";
const MAXIMUM_BATCHING_WINDOW_IN_SECONDS: &str = "MaximumBatchingWindowInSeconds";
const MAXIMUM_RECORD_AGE_IN_SECONDS: &str = "MaximumRecordAgeInSeconds";
const MAXIMUM_RETRY_ATTEMPTS: &str = "MaximumRetryAttempts";
const PARALLELIZATION_FACTOR: &str = "ParallelizationFactor";
const QUEUES: &str = "Queues";
const SCALING_CONFIG: &str = "ScalingConfig";
const STARTING_POSITION: &str = "StartingPosition";
const STARTING_POSITION_TIMESTAMP: &str = "StartingPositionTimestamp";
const TOPICS: &str = "Topics";
const TUMBLING_WINDOW_IN_SECONDS: &str = "TumblingWindowInSeconds";

/// The members of the structured properties above, as the type's schema spells them.
const FILTERS: &str = "Filters";
const PATTERN: &str = "Pattern";
const ON_FAILURE: &str = "OnFailure";
const DESTINATION: &str = "Destination";
const MAXIMUM_CONCURRENCY: &str = "MaximumConcurrency";

/// The properties of the type's schema this handler neither reports nor applies: the
/// configuration of the source kinds it does not stand a mapping up on, and the metrics,
/// logging and provisioned-poller settings of a mapping.
const NOT_APPLIED: &[&str] = &[
    "AmazonManagedKafkaEventSourceConfig",
    "DocumentDBEventSourceConfig",
    "LoggingConfig",
    "MetricsConfig",
    "ProvisionedPollerConfig",
    "SelfManagedEventSource",
    "SelfManagedKafkaEventSourceConfig",
    "SourceAccessConfigurations",
];

/// The states in which AWS Lambda is still carrying out a call on the mapping, so a request
/// following that call is still running.
const TRANSITIONAL_STATES: &[&str] = &["Creating", "Enabling", "Disabling", "Updating"];

/// The states a mapping settles in once a create or an update has been carried out.
const SETTLED_STATES: &[&str] = &["Enabled", "Disabled"];

/// The state a mapping is in while AWS Lambda removes it.
const DELETING: &str = "Deleting";

/// Whether `property` is one of this type's the OWNING service COMPUTES — the schema's
/// `readOnlyProperties`, which this crate's one catalogue of them holds
/// ([`crate::state::read_only_properties`]), with the primary identifier added back: a desired
/// state may not ask for the identifier either.
fn read_only_properties() -> Vec<String> {
    let mut computed = crate::state::read_only_properties(TYPE_NAME, IDENTIFIER_PROPERTY);
    computed.push(IDENTIFIER_PROPERTY.to_string());
    computed
}

/// The mapping `identifier` names in `region`, as AWS Lambda's own read reports it, or `None`
/// when that service holds no mapping under it.
pub async fn read(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
) -> Option<Value> {
    held(&super::functions::in_process_lambda(ctx, region), identifier)
        .await
        .map(|(_, model)| model)
}

/// The mapping `identifier` names, as `(the state AWS Lambda reports it in, the resource model
/// this service reports)` — or `None` for one that service does not hold.
async fn held(client: &::aws_sdk_lambda::Client, identifier: &str) -> Option<(String, Value)> {
    let reported = client
        .get_event_source_mapping()
        .uuid(identifier)
        .send()
        .await
        .ok()?;
    let tags = match reported.event_source_mapping_arn.as_deref() {
        Some(arn) => tags_of(client, arn).await,
        None => BTreeMap::new(),
    };
    let state = reported.state.clone().unwrap_or_default();
    Some((state, model(&reported, &tags)))
}

/// The tag set AWS Lambda holds for the mapping `arn` names, in key order — empty when that
/// service reports none (or would not answer: a model then carries no tags rather than a
/// read failing over them).
async fn tags_of(client: &::aws_sdk_lambda::Client, arn: &str) -> BTreeMap<String, String> {
    client
        .list_tags()
        .resource(arn)
        .send()
        .await
        .ok()
        .and_then(|listed| listed.tags)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// The mappings AWS Lambda holds in `region`, as `(primary identifier, resource model)` in
/// identifier order: at most `limit` of them, and only those whose identifier sorts AFTER
/// `after`.
///
/// `ListEventSourceMappings` reports them in its own order and one bounded page at a time,
/// while a resource listing of this service pages in IDENTIFIER order, so the pages are walked
/// and the window kept as they go. Each mapping of that window is then read back through the
/// same read `GetResource` uses, so the two cannot report different models for one mapping. A
/// page that service did not answer ends the walk, so what a listing reports is the window it
/// could read of that service's own inventory.
pub async fn list(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    after: Option<&str>,
    limit: usize,
) -> Vec<(String, Value)> {
    let client = super::functions::in_process_lambda(ctx, region);
    let mut identifiers: Vec<String> = Vec::new();
    let mut marker: Option<String> = None;
    for _ in 0..MAX_OWNING_PAGES {
        let Ok(page) = client
            .list_event_source_mappings()
            .set_marker(marker.clone())
            .send()
            .await
        else {
            break;
        };
        for mapping in page.event_source_mappings.clone().unwrap_or_default() {
            let Some(identifier) = mapping.uuid.clone() else {
                continue;
            };
            if after.is_none_or(|after| identifier.as_str() > after) {
                identifiers.push(identifier);
            }
        }
        identifiers.sort();
        identifiers.dedup();
        identifiers.truncate(limit);
        marker = page.next_marker;
        if marker.is_none() {
            break;
        }
    }
    let mut window = Vec::with_capacity(identifiers.len());
    for identifier in identifiers {
        if let Some((_, model)) = held(&client, &identifier).await {
            window.push((identifier, model));
        }
    }
    window
}

/// Create the mapping the resource model `properties` describes, in `region`, and answer the
/// UUID AWS Lambda assigned it — the primary identifier the resource then answers to.
///
/// "The name or ARN of the Lambda function" is the one member `CreateEventSourceMapping`
/// requires (and the one property the type's schema declares `required`), so a model naming
/// no function describes no mapping that could be created.
pub async fn create(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    properties: &Value,
) -> Result<String, Refusal> {
    let desired = DesiredMapping::read(properties, None)?;
    let Some(function_name) = desired.function_name.clone() else {
        return Err(Refusal::invalid(format!(
            "{FUNCTION_NAME} is required to create a resource of type {TYPE_NAME}"
        )));
    };
    let tags: HashMap<String, String> = desired.tags.iter().cloned().collect();
    super::functions::in_process_lambda(ctx, region)
        .create_event_source_mapping()
        .function_name(function_name)
        .set_event_source_arn(desired.event_source_arn.clone())
        .set_enabled(desired.enabled)
        .set_batch_size(desired.batch_size)
        .set_maximum_batching_window_in_seconds(desired.maximum_batching_window_in_seconds)
        .set_starting_position(
            desired
                .starting_position
                .as_deref()
                .map(::aws_sdk_lambda::types::EventSourcePosition::from),
        )
        .set_starting_position_timestamp(
            desired
                .starting_position_timestamp
                .map(::aws_smithy_types::DateTime::from_secs_f64),
        )
        .set_filter_criteria(desired.filter_criteria.clone())
        .set_function_response_types(desired.function_response_types())
        .set_maximum_record_age_in_seconds(desired.maximum_record_age_in_seconds)
        .set_maximum_retry_attempts(desired.maximum_retry_attempts)
        .set_bisect_batch_on_function_error(desired.bisect_batch_on_function_error)
        .set_parallelization_factor(desired.parallelization_factor)
        .set_tumbling_window_in_seconds(desired.tumbling_window_in_seconds)
        .set_destination_config(desired.destination_config.clone())
        .set_scaling_config(desired.scaling_config.clone())
        .set_queues(desired.queues.clone())
        .set_topics(desired.topics.clone())
        .set_kms_key_arn(desired.kms_key_arn.clone())
        .set_tags((!tags.is_empty()).then_some(tags))
        .send()
        .await
        .map_err(|error| refusal_of(error, Call::Create))?
        .uuid
        .ok_or_else(|| Refusal::rejected(NO_UUID.to_string()))
}

/// What a create answers with when AWS Lambda reported no UUID for the mapping it made:
/// nothing names the resource, so the request fails rather than reporting a success with no
/// identifier.
const NO_UUID: &str = "AWS Lambda reported no UUID for the event source mapping it created";

/// Apply the resource model `properties` to the mapping `identifier` names in `region`.
///
/// `UpdateEventSourceMapping` is the one call that changes a mapping that exists, and the
/// mapping's TAGS are changed by the tagging calls of that service (`TagResource`,
/// `UntagResource`), so a model that changes both is applied as those calls. The properties
/// that call takes no member for — the source, where in it polling starts — are the type's
/// `createOnlyProperties`, which a patch is refused for before any handler is asked.
pub async fn update(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
    properties: &Value,
) -> Result<(), Refusal> {
    let client = super::functions::in_process_lambda(ctx, region);
    let (_, held_model) = held(&client, identifier).await.ok_or(Refusal::NotFound)?;
    let desired = DesiredMapping::read(properties, Some(&held_model))?;
    // The queues and topics of a broker or stream source are members of the create alone:
    // `UpdateEventSourceMapping` takes neither, so a model that changes one asks for work no
    // call here carries out, which is refused rather than dropped.
    for property in [QUEUES, TOPICS] {
        if properties.get(property) != held_model.get(property) {
            return Err(Refusal::invalid(format!(
                "{property} of a {TYPE_NAME} that exists is not something this emulator's \
                 handler changes"
            )));
        }
    }
    client
        .update_event_source_mapping()
        .uuid(identifier)
        .set_function_name(desired.function_name.clone())
        .set_enabled(desired.enabled)
        .set_batch_size(desired.batch_size)
        .set_maximum_batching_window_in_seconds(desired.maximum_batching_window_in_seconds)
        .set_filter_criteria(desired.filter_criteria.clone())
        .set_function_response_types(desired.function_response_types())
        .set_maximum_record_age_in_seconds(desired.maximum_record_age_in_seconds)
        .set_maximum_retry_attempts(desired.maximum_retry_attempts)
        .set_bisect_batch_on_function_error(desired.bisect_batch_on_function_error)
        .set_parallelization_factor(desired.parallelization_factor)
        .set_tumbling_window_in_seconds(desired.tumbling_window_in_seconds)
        .set_destination_config(desired.destination_config.clone())
        .set_scaling_config(desired.scaling_config.clone())
        .set_kms_key_arn(desired.kms_key_arn.clone())
        .send()
        .await
        .map_err(|error| refusal_of(error, Call::Change))?;
    apply_tags(&client, &held_model, &desired.tags).await
}

/// Bring the mapping's tag set to `desired`: the keys the mapping holds that `desired` does
/// not are removed, and the pairs `desired` holds that the mapping does not are written.
async fn apply_tags(
    client: &::aws_sdk_lambda::Client,
    held_model: &Value,
    desired: &[(String, String)],
) -> Result<(), Refusal> {
    let held_tags: BTreeMap<String, String> = held_model
        .get(TAGS)
        .map(tag_entries)
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .collect();
    let desired: BTreeMap<String, String> = desired.iter().cloned().collect();
    if held_tags == desired {
        return Ok(());
    }
    let Some(arn) = held_model.get(EVENT_SOURCE_MAPPING_ARN).and_then(Value::as_str) else {
        return Err(Refusal::rejected(format!(
            "AWS Lambda reported no {EVENT_SOURCE_MAPPING_ARN} to change the tags of"
        )));
    };
    let removed: Vec<String> = held_tags
        .keys()
        .filter(|key| !desired.contains_key(*key))
        .cloned()
        .collect();
    if !removed.is_empty() {
        client
            .untag_resource()
            .resource(arn)
            .set_tag_keys(Some(removed))
            .send()
            .await
            .map_err(|error| refusal_of(error, Call::Change))?;
    }
    let written: HashMap<String, String> = desired
        .iter()
        .filter(|(key, value)| held_tags.get(*key) != Some(*value))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if !written.is_empty() {
        client
            .tag_resource()
            .resource(arn)
            .set_tags(Some(written))
            .send()
            .await
            .map_err(|error| refusal_of(error, Call::Change))?;
    }
    Ok(())
}

/// Delete the mapping `identifier` names in `region`.
pub async fn delete(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
) -> Result<(), Refusal> {
    super::functions::in_process_lambda(ctx, region)
        .delete_event_source_mapping()
        .uuid(identifier)
        .send()
        .await
        .map_err(|error| refusal_of(error, Call::Change))
        .map(|_| ())
}

/// Where AWS Lambda's own lifecycle for the mapping `identifier` names has got to, for a
/// request that is following it.
///
/// A create or an update is carried out once that service reports the mapping out of the
/// state the call put it in — `Enabled` or `Disabled` — and a delete once it holds no mapping
/// under the identifier at all. A mapping that service starts DELETING while a create or an
/// update is being followed is one the operation did not ask for, which fails the request in
/// that service's own terms.
pub async fn progress(
    ctx: &smithy_server_runtime::OperationContext<'_>,
    region: &str,
    identifier: &str,
    operation: &str,
) -> Progress {
    let client = super::functions::in_process_lambda(ctx, region);
    let reported = held(&client, identifier).await;
    if operation == crate::state::OPERATION_DELETE {
        return match reported {
            Some(_) => Progress::Running,
            None => Progress::Settled(None),
        };
    }
    match reported {
        None => Progress::Failed(Refusal::NotFound),
        Some((state, _)) if TRANSITIONAL_STATES.contains(&state.as_str()) => Progress::Running,
        Some((state, model)) if SETTLED_STATES.contains(&state.as_str()) => {
            Progress::Settled(Some(model))
        }
        Some((state, _)) => Progress::Failed(Refusal::rejected(unreported_failure(&state))),
    }
}

/// The diagnostic for a mapping AWS Lambda reports in a state the operation did not ask for.
fn unreported_failure(state: &str) -> String {
    if state == DELETING {
        return "AWS Lambda is deleting the event source mapping".to_string();
    }
    format!("AWS Lambda reports the event source mapping in state {state:?}")
}

/// One mapping as the resource model this service reports: the schema properties the read
/// ANSWERS, and only those the mapping HAS — a property the read carries nothing for, or an
/// empty list, is absent rather than reported empty.
fn model(
    reported: &::aws_sdk_lambda::operation::get_event_source_mapping::GetEventSourceMappingOutput,
    tags: &BTreeMap<String, String>,
) -> Value {
    let mut model = Map::new();
    for (property, value) in [
        (IDENTIFIER_PROPERTY, reported.uuid.clone()),
        (EVENT_SOURCE_MAPPING_ARN, reported.event_source_mapping_arn.clone()),
        (FUNCTION_NAME, reported.function_arn.clone()),
        (EVENT_SOURCE_ARN, reported.event_source_arn.clone()),
        (
            STARTING_POSITION,
            reported
                .starting_position
                .as_ref()
                .map(|position| position.as_str().to_string()),
        ),
        (KMS_KEY_ARN, reported.kms_key_arn.clone()),
    ] {
        if let Some(value) = value {
            model.insert(property.to_string(), Value::from(value));
        }
    }
    for (property, value) in [
        (BATCH_SIZE, reported.batch_size),
        (
            MAXIMUM_BATCHING_WINDOW_IN_SECONDS,
            reported.maximum_batching_window_in_seconds,
        ),
        (MAXIMUM_RECORD_AGE_IN_SECONDS, reported.maximum_record_age_in_seconds),
        (MAXIMUM_RETRY_ATTEMPTS, reported.maximum_retry_attempts),
        (PARALLELIZATION_FACTOR, reported.parallelization_factor),
        (TUMBLING_WINDOW_IN_SECONDS, reported.tumbling_window_in_seconds),
    ] {
        if let Some(value) = value {
            model.insert(property.to_string(), Value::from(value));
        }
    }
    if let Some(bisect) = reported.bisect_batch_on_function_error {
        model.insert(BISECT_BATCH_ON_FUNCTION_ERROR.to_string(), Value::from(bisect));
    }
    if let Some(enabled) = reported.state.as_deref().and_then(enabled_of) {
        model.insert(ENABLED.to_string(), Value::from(enabled));
    }
    if let Some(timestamp) = &reported.starting_position_timestamp {
        model.insert(
            STARTING_POSITION_TIMESTAMP.to_string(),
            Value::from(timestamp.as_secs_f64()),
        );
    }
    for (property, values) in [
        (QUEUES, reported.queues.clone().unwrap_or_default()),
        (TOPICS, reported.topics.clone().unwrap_or_default()),
        (
            FUNCTION_RESPONSE_TYPES,
            reported
                .function_response_types
                .iter()
                .flatten()
                .map(|kind| kind.as_str().to_string())
                .collect(),
        ),
    ] {
        if !values.is_empty() {
            model.insert(
                property.to_string(),
                Value::Array(values.into_iter().map(Value::from).collect()),
            );
        }
    }
    if let Some(criteria) = &reported.filter_criteria {
        let filters: Vec<Value> = criteria
            .filters
            .iter()
            .flatten()
            .map(|filter| {
                let mut rendered = Map::new();
                if let Some(pattern) = &filter.pattern {
                    rendered.insert(PATTERN.to_string(), Value::from(pattern.clone()));
                }
                Value::Object(rendered)
            })
            .collect();
        if !filters.is_empty() {
            model.insert(
                FILTER_CRITERIA.to_string(),
                Value::Object(Map::from_iter([(FILTERS.to_string(), Value::Array(filters))])),
            );
        }
    }
    if let Some(destination) = reported
        .destination_config
        .as_ref()
        .and_then(|config| config.on_failure.as_ref())
        .and_then(|on_failure| on_failure.destination.clone())
        .filter(|destination| !destination.is_empty())
    {
        model.insert(
            DESTINATION_CONFIG.to_string(),
            ::serde_json::json!({ ON_FAILURE: { DESTINATION: destination } }),
        );
    }
    if let Some(concurrency) = reported
        .scaling_config
        .as_ref()
        .and_then(|config| config.maximum_concurrency)
    {
        model.insert(
            SCALING_CONFIG.to_string(),
            ::serde_json::json!({ MAXIMUM_CONCURRENCY: concurrency }),
        );
    }
    if !tags.is_empty() {
        model.insert(
            TAGS.to_string(),
            Value::Array(
                tags.iter()
                    .map(|(key, value)| {
                        Value::Object(Map::from_iter([
                            (TAG_KEY.to_string(), Value::from(key.clone())),
                            (TAG_VALUE.to_string(), Value::from(value.clone())),
                        ]))
                    })
                    .collect(),
            ),
        );
    }
    Value::Object(model)
}

/// The mapping's STATE read as the type's `Enabled` switch: a mapping that is `Disabled` or
/// on its way there has its polling paused, one that is `Enabled`, on its way there or being
/// created with polling asked for has it running, and a state that says neither (an update or
/// a delete in progress) states nothing about it.
fn enabled_of(state: &str) -> Option<bool> {
    match state {
        "Enabled" | "Enabling" | "Creating" => Some(true),
        "Disabled" | "Disabling" => Some(false),
        _ => None,
    }
}

/// What a resource model asks a mapping to be: the members AWS Lambda's own calls take, each
/// read off the model's properties.
#[derive(Debug, Default)]
struct DesiredMapping {
    function_name: Option<String>,
    event_source_arn: Option<String>,
    enabled: Option<bool>,
    batch_size: Option<i32>,
    maximum_batching_window_in_seconds: Option<i32>,
    starting_position: Option<String>,
    starting_position_timestamp: Option<f64>,
    filter_criteria: Option<::aws_sdk_lambda::types::FilterCriteria>,
    function_response_types: Option<Vec<String>>,
    maximum_record_age_in_seconds: Option<i32>,
    maximum_retry_attempts: Option<i32>,
    bisect_batch_on_function_error: Option<bool>,
    parallelization_factor: Option<i32>,
    tumbling_window_in_seconds: Option<i32>,
    destination_config: Option<::aws_sdk_lambda::types::DestinationConfig>,
    scaling_config: Option<::aws_sdk_lambda::types::ScalingConfig>,
    queues: Option<Vec<String>>,
    topics: Option<Vec<String>>,
    kms_key_arn: Option<String>,
    tags: Vec<(String, String)>,
}

impl DesiredMapping {
    /// Read `properties` as the model of a mapping — or state why AWS Lambda would not take it.
    ///
    /// `held` is the model the mapping ALREADY reports, for a model applied to a mapping that
    /// exists, and `None` for one that describes a mapping to create. The type's read-only
    /// properties are the owning service's to compute, and the properties this handler does
    /// not apply ([`NOT_APPLIED`]) are ones it reports nothing for: a model may carry either
    /// only with the value the mapping already reports, and a create, where there is no
    /// mapping to report one, may carry neither at all.
    ///
    /// A model applied to a mapping that exists may also not DROP a property the mapping
    /// reports: `UpdateEventSourceMapping` changes the members it is given and leaves the
    /// others as they are, so a model without one asks for a removal no call here carries out.
    fn read(properties: &Value, held: Option<&Value>) -> Result<Self, Refusal> {
        let Some(model) = properties.as_object() else {
            return Err(Refusal::invalid(format!(
                "{TYPE_NAME} requires a resource model of its properties"
            )));
        };
        let mut desired = Self::default();
        let computed = read_only_properties();
        for (property, value) in model {
            if computed.contains(property) {
                if held.and_then(|held| held.get(property)) != Some(value) {
                    return Err(Refusal::invalid(format!(
                        "{property} is a read-only property of {TYPE_NAME}"
                    )));
                }
                continue;
            }
            if NOT_APPLIED.contains(&property.as_str()) {
                if held.and_then(|held| held.get(property)) != Some(value) {
                    return Err(Refusal::invalid(format!(
                        "{property} is a property of {TYPE_NAME} this emulator's handler does \
                         not apply"
                    )));
                }
                continue;
            }
            match property.as_str() {
                FUNCTION_NAME => desired.function_name = Some(text(property, value)?),
                EVENT_SOURCE_ARN => desired.event_source_arn = Some(text(property, value)?),
                ENABLED => desired.enabled = Some(flag(property, value)?),
                BATCH_SIZE => desired.batch_size = Some(count(property, value)?),
                MAXIMUM_BATCHING_WINDOW_IN_SECONDS => {
                    desired.maximum_batching_window_in_seconds = Some(count(property, value)?);
                }
                STARTING_POSITION => desired.starting_position = Some(text(property, value)?),
                STARTING_POSITION_TIMESTAMP => {
                    desired.starting_position_timestamp = Some(value.as_f64().ok_or_else(|| {
                        Refusal::invalid(format!("{property} must be a number"))
                    })?);
                }
                FILTER_CRITERIA => desired.filter_criteria = Some(filter_criteria_of(value)?),
                FUNCTION_RESPONSE_TYPES => {
                    desired.function_response_types = Some(text_list(property, value)?);
                }
                MAXIMUM_RECORD_AGE_IN_SECONDS => {
                    desired.maximum_record_age_in_seconds = Some(count(property, value)?);
                }
                MAXIMUM_RETRY_ATTEMPTS => {
                    desired.maximum_retry_attempts = Some(count(property, value)?);
                }
                BISECT_BATCH_ON_FUNCTION_ERROR => {
                    desired.bisect_batch_on_function_error = Some(flag(property, value)?);
                }
                PARALLELIZATION_FACTOR => {
                    desired.parallelization_factor = Some(count(property, value)?);
                }
                TUMBLING_WINDOW_IN_SECONDS => {
                    desired.tumbling_window_in_seconds = Some(count(property, value)?);
                }
                DESTINATION_CONFIG => {
                    desired.destination_config = Some(destination_config_of(value)?);
                }
                SCALING_CONFIG => desired.scaling_config = Some(scaling_config_of(value)?),
                QUEUES => desired.queues = Some(text_list(property, value)?),
                TOPICS => desired.topics = Some(text_list(property, value)?),
                KMS_KEY_ARN => desired.kms_key_arn = Some(text(property, value)?),
                TAGS => desired.tags = tag_entries(value)?,
                other => {
                    return Err(Refusal::invalid(format!(
                        "{other} is not a property of {TYPE_NAME}"
                    )));
                }
            }
        }
        if let Some(held) = held.and_then(Value::as_object) {
            for property in held.keys() {
                if property != TAGS && !computed.contains(property) && !model.contains_key(property)
                {
                    return Err(Refusal::invalid(format!(
                        "{property} of a {TYPE_NAME} that exists can be changed but not removed \
                         by this emulator's handler"
                    )));
                }
            }
        }
        Ok(desired)
    }

    /// The function response types the model states, as the values AWS Lambda's calls take.
    fn function_response_types(&self) -> Option<Vec<::aws_sdk_lambda::types::FunctionResponseType>> {
        self.function_response_types.as_ref().map(|kinds| {
            kinds
                .iter()
                .map(|kind| ::aws_sdk_lambda::types::FunctionResponseType::from(kind.as_str()))
                .collect()
        })
    }
}

/// The members of a structured property `value` carries, or why it is not the object of
/// members `property` takes.
fn members<'a>(property: &str, value: &'a Value) -> Result<&'a Map<String, Value>, Refusal> {
    value
        .as_object()
        .ok_or_else(|| Refusal::invalid(format!("{property} must be an object of its members")))
}

/// The refusal for a member the type's schema does not declare for `property`.
fn undeclared_member(member: &str, property: &str) -> Refusal {
    Refusal::invalid(format!(
        "{member} is not a member of {property} of {TYPE_NAME}"
    ))
}

/// The `FilterCriteria` a model states — `{ "Filters": [ { "Pattern": "..." } ] }` — as the
/// structure AWS Lambda's calls take.
fn filter_criteria_of(value: &Value) -> Result<::aws_sdk_lambda::types::FilterCriteria, Refusal> {
    let mut criteria = ::aws_sdk_lambda::types::FilterCriteria::builder();
    let mut filters = Vec::new();
    for (member, stated) in members(FILTER_CRITERIA, value)? {
        if member != FILTERS {
            return Err(undeclared_member(member, FILTER_CRITERIA));
        }
        let Some(entries) = stated.as_array() else {
            return Err(Refusal::invalid(format!(
                "{FILTERS} of {FILTER_CRITERIA} must be a list of filters"
            )));
        };
        for entry in entries {
            let mut filter = ::aws_sdk_lambda::types::Filter::builder();
            for (member, stated) in members(FILTERS, entry)? {
                if member != PATTERN {
                    return Err(undeclared_member(member, FILTERS));
                }
                filter = filter.pattern(text(PATTERN, stated)?);
            }
            filters.push(filter.build());
        }
    }
    criteria = criteria.set_filters(Some(filters));
    Ok(criteria.build())
}

/// The `DestinationConfig` a model states — `{ "OnFailure": { "Destination": "..." } }` — as
/// the structure AWS Lambda's calls take.
fn destination_config_of(
    value: &Value,
) -> Result<::aws_sdk_lambda::types::DestinationConfig, Refusal> {
    let mut config = ::aws_sdk_lambda::types::DestinationConfig::builder();
    for (member, stated) in members(DESTINATION_CONFIG, value)? {
        if member != ON_FAILURE {
            return Err(undeclared_member(member, DESTINATION_CONFIG));
        }
        let mut on_failure = ::aws_sdk_lambda::types::OnFailure::builder();
        for (member, stated) in members(ON_FAILURE, stated)? {
            if member != DESTINATION {
                return Err(undeclared_member(member, ON_FAILURE));
            }
            on_failure = on_failure.destination(text(DESTINATION, stated)?);
        }
        config = config.on_failure(on_failure.build());
    }
    Ok(config.build())
}

/// The `ScalingConfig` a model states — `{ "MaximumConcurrency": n }` — as the structure AWS
/// Lambda's calls take.
fn scaling_config_of(value: &Value) -> Result<::aws_sdk_lambda::types::ScalingConfig, Refusal> {
    let mut config = ::aws_sdk_lambda::types::ScalingConfig::builder();
    for (member, stated) in members(SCALING_CONFIG, value)? {
        if member != MAXIMUM_CONCURRENCY {
            return Err(undeclared_member(member, SCALING_CONFIG));
        }
        config = config.maximum_concurrency(count(MAXIMUM_CONCURRENCY, stated)?);
    }
    Ok(config.build())
}

/// Which call a refusal came back from, which decides what a `ResourceConflictException`
/// means: for a create, that a mapping of that function to that source already exists; for
/// any other call, that the mapping is in a state the call cannot be made in.
#[derive(Debug, Clone, Copy)]
enum Call {
    Create,
    Change,
}

/// A call AWS Lambda refused, as the refusal this service reports: the error code that
/// service NAMED decides which handler verdict the resource operation request fails with, and
/// the message it worded is the diagnostic, passed on rather than re-worded.
fn refusal_of<E>(
    error: ::aws_smithy_runtime_api::client::result::SdkError<
        E,
        ::aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
    call: Call,
) -> Refusal
where
    ::aws_smithy_runtime_api::client::result::SdkError<
        E,
        ::aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >: ::aws_smithy_types::error::metadata::ProvideErrorMetadata + ::std::fmt::Display,
{
    let (code, detail) = answered_error(error);
    match (code.as_str(), call) {
        // The modelled 404 of every read, update and delete of a mapping: that service holds
        // no such mapping.
        ("ResourceNotFoundException", Call::Change) => Refusal::NotFound,
        // "The resource already exists, or another operation is in progress."
        ("ResourceConflictException", Call::Create) => Refusal::already_exists(detail),
        ("ResourceConflictException" | "ResourceInUseException", _) => Refusal::rejected(detail),
        ("TooManyRequestsException", _) => Refusal::at_capacity(detail),
        // "One of the parameters in the request is not valid" — and, for a create, the
        // function or the source the mapping names not being there — which for this type is a
        // fault in the resource model the request carried.
        ("InvalidParameterValueException" | "ResourceNotFoundException", _) => {
            Refusal::invalid(detail)
        }
        _ => Refusal::rejected(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model of a mapping that this reader takes, as the rows below vary it.
    fn mapping_model() -> Value {
        ::serde_json::json!({
            FUNCTION_NAME: "a-function",
            EVENT_SOURCE_ARN: "arn:aws:sqs:us-east-1:000000000000:a-queue",
            BATCH_SIZE: 5,
        })
    }

    /// The type's read-only properties are the ones no desired state may ask for: a create
    /// that names any of them describes a mapping AWS Lambda would not make.
    #[test]
    fn a_create_may_not_name_a_read_only_property() {
        let computed = read_only_properties();
        for expected in [IDENTIFIER_PROPERTY, EVENT_SOURCE_MAPPING_ARN] {
            assert!(
                computed.contains(&expected.to_string()),
                "expected {expected} to be one the owning service computes, got {computed:?}"
            );
        }
        for property in &computed {
            let mut model = mapping_model();
            model[property.as_str()] = ::serde_json::json!("anything");
            assert_eq!(
                DesiredMapping::read(&model, None).err(),
                Some(Refusal::invalid(format!(
                    "{property} is a read-only property of {TYPE_NAME}"
                ))),
                "property {property:?}: expected a create naming it to be refused"
            );
        }
    }

    /// A property the type's schema does not declare asks for something no handler applies,
    /// and one this handler does not apply may only carry what the read reports — which, for
    /// a create, is nothing at all.
    #[test]
    fn a_property_this_handler_does_not_take_is_refused() {
        let mut undeclared = mapping_model();
        undeclared["ThisPropertyDoesNotExist"] = ::serde_json::json!(1);
        assert_eq!(
            DesiredMapping::read(&undeclared, None).err(),
            Some(Refusal::invalid(format!(
                "ThisPropertyDoesNotExist is not a property of {TYPE_NAME}"
            )))
        );
        for property in NOT_APPLIED {
            let mut model = mapping_model();
            model[*property] = ::serde_json::json!({});
            assert_eq!(
                DesiredMapping::read(&model, None).err(),
                Some(Refusal::invalid(format!(
                    "{property} is a property of {TYPE_NAME} this emulator's handler does not \
                     apply"
                ))),
                "property {property:?}: expected a model asking for it to be refused"
            );
        }
    }

    /// The structured properties take exactly the members the schema declares for them.
    #[test]
    fn structured_properties_take_only_their_declared_members() {
        let rows = [
            (
                FILTER_CRITERIA,
                ::serde_json::json!({ FILTERS: [{ PATTERN: "{\"body\":[\"a\"]}" }] }),
                ::serde_json::json!({ FILTERS: [{ "Expression": "x" }] }),
                format!("Expression is not a member of {FILTERS} of {TYPE_NAME}"),
            ),
            (
                DESTINATION_CONFIG,
                ::serde_json::json!({ ON_FAILURE: { DESTINATION: "arn:aws:sqs:us-east-1:000000000000:dlq" } }),
                ::serde_json::json!({ "OnSuccess": { DESTINATION: "x" } }),
                format!("OnSuccess is not a member of {DESTINATION_CONFIG} of {TYPE_NAME}"),
            ),
            (
                SCALING_CONFIG,
                ::serde_json::json!({ MAXIMUM_CONCURRENCY: 5 }),
                ::serde_json::json!({ "MinimumConcurrency": 2 }),
                format!("MinimumConcurrency is not a member of {SCALING_CONFIG} of {TYPE_NAME}"),
            ),
        ];
        for (property, taken, refused, expected) in rows {
            let mut model = mapping_model();
            model[property] = taken;
            assert!(
                DesiredMapping::read(&model, None).is_ok(),
                "property {property}: expected the declared members to be taken"
            );
            model[property] = refused;
            assert_eq!(
                DesiredMapping::read(&model, None).err(),
                Some(Refusal::invalid(expected)),
                "property {property}: expected an undeclared member to be refused"
            );
        }
    }

    /// A model applied to a mapping that exists may carry the read-only values the read
    /// reported, and may not drop a property the mapping reports.
    #[test]
    fn an_update_takes_what_the_read_reported_and_drops_nothing() {
        let held = ::serde_json::json!({
            IDENTIFIER_PROPERTY: "a-uuid",
            EVENT_SOURCE_MAPPING_ARN: "arn:aws:lambda:us-east-1:000000000000:event-source-mapping:a-uuid",
            FUNCTION_NAME: "arn:aws:lambda:us-east-1:000000000000:function:a-function",
            BATCH_SIZE: 5,
        });
        let mut desired = held.clone();
        desired[BATCH_SIZE] = ::serde_json::json!(7);
        let read = DesiredMapping::read(&desired, Some(&held)).expect("a round-tripped model");
        assert_eq!(read.batch_size, Some(7));
        let mut dropped = held.clone();
        dropped.as_object_mut().expect("an object").remove(BATCH_SIZE);
        assert_eq!(
            DesiredMapping::read(&dropped, Some(&held)).err(),
            Some(Refusal::invalid(format!(
                "{BATCH_SIZE} of a {TYPE_NAME} that exists can be changed but not removed by \
                 this emulator's handler"
            )))
        );
    }

    /// The `Enabled` switch is the mapping's state read as one, and a state that says neither
    /// states nothing.
    #[test]
    fn enabled_is_the_state_read_as_a_switch() {
        for (state, expected) in [
            ("Enabled", Some(true)),
            ("Enabling", Some(true)),
            ("Creating", Some(true)),
            ("Disabled", Some(false)),
            ("Disabling", Some(false)),
            ("Updating", None),
            ("Deleting", None),
        ] {
            assert_eq!(enabled_of(state), expected, "state {state:?}");
        }
    }
}
