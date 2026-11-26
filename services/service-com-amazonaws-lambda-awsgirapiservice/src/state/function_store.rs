// SPDX-License-Identifier: CC0-1.0

//! The REGION a function, and an event source mapping, belongs to.
//!
//! # A function is a regional resource
//!
//! A Lambda function is created in ONE Region and every ARN it is named by carries that Region
//! (`arn:<partition>:lambda:<region>:<account>:function:<name>`), so the Region is part of the
//! identity of a function rather than a label on it: the same function name in two Regions is
//! two functions, each with its own configuration, versions, aliases, policies and tags. That
//! is why [`ComAmazonawsLambdaAwsgirapiserviceState::functions`] is keyed by the pair
//! ([`FunctionKey`]) and every request-scoped read goes through
//! [`ComAmazonawsLambdaAwsgirapiserviceState::function`],
//! [`ComAmazonawsLambdaAwsgirapiserviceState::function_mut`] or
//! [`ComAmazonawsLambdaAwsgirapiserviceState::functions_in`] with the Region the request was
//! sent to ([`super::request_region`]): a function created elsewhere is not held under the
//! Region a request addressed, so a bare name no function of that Region was created under
//! reports as absent, and a create of a name another Region already holds conflicts with
//! nothing.
//!
//! Work that runs with no request — an asynchronous delivery, a poller's pass, a durable
//! execution's journal, a released execution slot — addresses the function by the key it was
//! handed when that work began: the Region the invocation ran in or the mapping was created in,
//! never a name alone.
//!
//! # An event source mapping is a regional resource
//!
//! A mapping is created in the Region of the request that created it, which its own ARN
//! carries ([`super::event_source_mapping_arn`]), and it invokes a function of that same
//! Region. The store keys mappings by UUID — an identifier that is unique on its own — but a
//! request reads one only through [`ComAmazonawsLambdaAwsgirapiserviceState::event_source_mapping_in`]
//! / [`ComAmazonawsLambdaAwsgirapiserviceState::event_source_mapping_in_mut`] or lists them
//! through [`ComAmazonawsLambdaAwsgirapiserviceState::event_source_mappings_in`], so a
//! mapping of another Region is absent to it.

use super::*;

/// The key one function is stored under: the Region it was created in, then its bare function
/// name.
///
/// In that order, so a `BTreeMap` of them groups a Region's functions together and orders them
/// by name inside the group — which is the order `ListFunctions` pages through.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FunctionKey {
    /// The Region the function was created in.
    pub region: String,
    /// The bare function name.
    pub name: String,
}

impl FunctionKey {
    /// The key `name` has in `region`.
    #[must_use]
    pub fn new(region: &str, name: &str) -> Self {
        Self {
            region: region.to_string(),
            name: name.to_string(),
        }
    }

    /// The key of the function the function ARN `arn` names (qualified or not), or `None` when
    /// the value is not a function ARN that carries a Region.
    #[must_use]
    pub fn of_arn(arn: &str) -> Option<Self> {
        let reference = parse_function_reference(arn)?;
        let region = reference.region?;
        Some(Self {
            region,
            name: reference.name,
        })
    }
}

impl ::std::fmt::Display for FunctionKey {
    /// The function's name, as every log line and metric dimension of this service names it.
    fn fmt(&self, formatter: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
        formatter.write_str(&self.name)
    }
}

/// The key `name` has in `region`; see [`FunctionKey`].
#[must_use]
pub fn function_key(region: &str, name: &str) -> FunctionKey {
    FunctionKey::new(region, name)
}

impl FunctionRecord {
    /// The key this function is stored under: its own Region and name.
    #[must_use]
    pub fn key(&self) -> FunctionKey {
        FunctionKey::new(&self.region, &self.config.name)
    }
}

impl super::execution::Invocation {
    /// The key of the function this invocation runs: the one of the Region it was invoked in.
    #[must_use]
    pub fn function_key(&self) -> FunctionKey {
        FunctionKey::new(&self.region, &self.function_name)
    }
}

impl EventSourceMappingRecord {
    /// The Region this mapping was created in, which its ARN carries
    /// (`arn:<partition>:lambda:<region>:<account>:event-source-mapping:<uuid>`).
    #[must_use]
    pub fn region(&self) -> &str {
        self.arn.split(':').nth(3).unwrap_or(DEFAULT_REGION)
    }

    /// The key of the function this mapping invokes: a function of the mapping's own Region.
    #[must_use]
    pub fn function_key(&self) -> FunctionKey {
        FunctionKey::of_arn(&self.function_arn)
            .unwrap_or_else(|| FunctionKey::new(self.region(), &self.function_name))
    }
}

impl ComAmazonawsLambdaAwsgirapiserviceState {
    /// The function `name` created in `region`, or `None` when this Region holds no function
    /// under that name — including when ANOTHER Region holds one.
    #[must_use]
    pub fn function(&self, region: &str, name: &str) -> Option<&FunctionRecord> {
        self.functions.get(&function_key(region, name))
    }

    /// [`Self::function`] for an operation that CHANGES the function it resolves.
    #[must_use]
    pub fn function_mut(&mut self, region: &str, name: &str) -> Option<&mut FunctionRecord> {
        self.functions.get_mut(&function_key(region, name))
    }

    /// Whether `region` holds a function named `name`.
    #[must_use]
    pub fn holds_function(&self, region: &str, name: &str) -> bool {
        self.functions.contains_key(&function_key(region, name))
    }

    /// The function the mapping `mapping` invokes: the one of the mapping's own Region.
    #[must_use]
    pub fn mapped_function(&self, mapping: &EventSourceMappingRecord) -> Option<&FunctionRecord> {
        self.functions.get(&mapping.function_key())
    }

    /// Every function created in `region`, in function-name order — the functions a request
    /// made in that Region can see at all.
    ///
    /// The Region is the map key's PREFIX ([`FunctionKey`]), so the Region's functions are one
    /// contiguous range of the map: it is walked from the Region's first possible key and
    /// stopped at the first key of another Region, rather than scanned whole.
    pub fn functions_in<'s>(
        &'s self,
        region: &'s str,
    ) -> impl Iterator<Item = &'s FunctionRecord> + 's {
        self.functions
            .range(function_key(region, "")..)
            .take_while(move |(key, _)| key.region == region)
            .map(|(_, record)| record)
    }

    /// Every Region this store holds at least one function in, in order.
    #[must_use]
    pub fn function_regions(&self) -> BTreeSet<String> {
        self.functions.keys().map(|key| key.region.clone()).collect()
    }

    /// The mapping `uuid` names, when it was created in `region`; `None` for a UUID this store
    /// holds no mapping under and for a mapping of another Region.
    #[must_use]
    pub fn event_source_mapping_in(
        &self,
        region: &str,
        uuid: &str,
    ) -> Option<&EventSourceMappingRecord> {
        self.event_source_mappings
            .get(uuid)
            .filter(|mapping| mapping.region() == region)
    }

    /// [`Self::event_source_mapping_in`] for an operation that CHANGES the mapping.
    #[must_use]
    pub fn event_source_mapping_in_mut(
        &mut self,
        region: &str,
        uuid: &str,
    ) -> Option<&mut EventSourceMappingRecord> {
        self.event_source_mappings
            .get_mut(uuid)
            .filter(|mapping| mapping.region() == region)
    }

    /// Every mapping created in `region`, in UUID order — the order `ListEventSourceMappings`
    /// pages through.
    pub fn event_source_mappings_in<'s>(
        &'s self,
        region: &'s str,
    ) -> impl Iterator<Item = &'s EventSourceMappingRecord> + 's {
        self.event_source_mappings
            .values()
            .filter(move |mapping| mapping.region() == region)
    }
}
