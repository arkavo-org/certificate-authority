//! Native Amazon DynamoDB fenced CAS high-water mark store (`[hwm_dynamodb]`).
//!
//! Implements [`HighWaterMarkStore`] using ONLY strongly consistent `GetItem`
//! (`ConsistentRead: true`) and conditional `UpdateItem` (with
//! `ReturnValuesOnConditionCheckFailure = "ALL_OLD"`) so the CA's IAM role can
//! explicitly deny `PutItem`, `DeleteItem`, `BatchWriteItem`, `UpdateTable`,
//! and `Restore*` while scoping access to `dynamodb:LeadingKeys`.
//!
//! Every DynamoDB attribute name in `UpdateExpression` and `ConditionExpression`
//! is aliased via `ExpressionAttributeNames` to eliminate reserved-word bugs.
//!
//! Supports explicit `endpoint_url` because DynamoDB Interface VPC Endpoints
//! (AWS PrivateLink) do not support Private DNS.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use arkavo_aws::{
    DynamoDbClient, DynamoItem, DynamoUpdateOutcome, DynamoUpdateRequest,
    default_credential_provider, dynamo_str, dynamo_u64, get_dynamo_str, get_dynamo_u64,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::fs_guard::check_hardened_file;
use crate::hwm::{HighWaterMark, HighWaterMarkStore, HwmError};

const DEFAULT_PK_ATTR: &str = "pk";
const HWM_SCHEMA_VERSION: u64 = 1;
const MAX_FENCE_ACQUIRE_RETRIES: usize = 8;

/// Data attribute names managed by this store (a custom `partition_key_attr`
/// must never collide with any of these).
const RESERVED_DATA_ATTRS: [&str; 10] = [
    "version_schema",
    "log_origin",
    "log_number",
    "size",
    "root_b64",
    "landmark_number",
    "landmark_tree_size",
    "bundle_sequence",
    "fencing_token",
    "version",
];

/// TOML configuration (`[hwm_dynamodb]`) for [`DynamoDbHwmStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamoDbHwmConfig {
    /// AWS region (e.g., `"us-east-1"`).
    pub region: String,
    /// DynamoDB table name (must have deletion protection enabled and no TTL).
    pub table_name: String,
    /// String partition key attribute name (default `"pk"`).
    #[serde(default)]
    pub partition_key_attr: Option<String>,
    /// Optional explicit HTTPS endpoint URL (required when using a DynamoDB
    /// Interface VPC Endpoint, e.g., `https://vpce-...dynamodb.<region>.vpce.amazonaws.com`).
    #[serde(default)]
    pub endpoint_url: Option<String>,
    /// Optional custom PEM CA bundle overriding embedded Amazon Trust Services roots
    /// (must pass hardened `fs_guard` checks: non-symlink, non-writable, root/admin-owned).
    #[serde(default)]
    pub ca_bundle: Option<PathBuf>,
    /// Optional request timeout in seconds (default `15`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Explicit opt-in allowing static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`
    /// env vars when EKS Pod Identity is absent (for local `kind`/dev testing only;
    /// refused outside `.test` without `--allow-documentation-pen`; IMDS is always disabled).
    #[serde(default)]
    pub allow_static_env_credentials: bool,
}

/// Fenced compare-and-set [`HighWaterMarkStore`] backed by Amazon DynamoDB.
pub struct DynamoDbHwmStore {
    table_name: String,
    pk_attr: String,
    client: DynamoDbClient,
}

impl std::fmt::Debug for DynamoDbHwmStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamoDbHwmStore")
            .field("table_name", &self.table_name)
            .field("pk_attr", &self.pk_attr)
            .finish()
    }
}

impl DynamoDbHwmStore {
    /// Creates a [`DynamoDbHwmStore`] from TOML configuration.
    ///
    /// # Errors
    ///
    /// Fails closed if `table_name`, `partition_key_attr`, `ca_bundle`, `region`,
    /// `endpoint_url`, or credentials are invalid.
    pub fn new(config: &DynamoDbHwmConfig) -> Result<Self, HwmError> {
        let timeout = match config.timeout_secs {
            Some(0) => {
                return Err(HwmError::Backend(
                    "hwm_dynamodb timeout_secs must be at least 1".to_owned(),
                ));
            }
            Some(secs) => Some(Duration::from_secs(secs)),
            None => None,
        };
        if let Some(ca_bundle) = &config.ca_bundle {
            check_hardened_file(ca_bundle, false).map_err(|err| {
                HwmError::Backend(format!(
                    "hwm_dynamodb ca_bundle {}: {}",
                    ca_bundle.display(),
                    err.message()
                ))
            })?;
        }
        if config.allow_static_env_credentials {
            tracing::warn!(
                table = %config.table_name,
                "hwm_dynamodb allow_static_env_credentials is enabled; use EKS Pod Identity in production"
            );
        }
        let creds = default_credential_provider(config.allow_static_env_credentials)
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        let client = DynamoDbClient::new(
            &config.region,
            config.endpoint_url.as_deref(),
            config.ca_bundle.as_deref(),
            timeout,
            creds,
        )
        .map_err(|err| HwmError::Backend(err.to_string()))?;
        Self::with_client(
            &config.table_name,
            config.partition_key_attr.as_deref(),
            client,
        )
    }

    /// Creates a [`DynamoDbHwmStore`] around a pre-constructed [`DynamoDbClient`]
    /// (used directly by unit/integration tests).
    ///
    /// # Errors
    ///
    /// Fails if `table_name` or `pk_attr` is empty/invalid or collides with a data attribute.
    pub fn with_client(
        table_name: &str,
        pk_attr: Option<&str>,
        client: DynamoDbClient,
    ) -> Result<Self, HwmError> {
        if table_name.trim().is_empty() {
            return Err(HwmError::Backend(
                "hwm_dynamodb table_name must not be empty".to_owned(),
            ));
        }
        let pk_attr = pk_attr.unwrap_or(DEFAULT_PK_ATTR);
        if pk_attr.is_empty()
            || !pk_attr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(HwmError::Backend(
                "hwm_dynamodb partition_key_attr contains invalid characters".to_owned(),
            ));
        }
        if RESERVED_DATA_ATTRS.contains(&pk_attr) {
            return Err(HwmError::Backend(format!(
                "hwm_dynamodb partition_key_attr '{pk_attr}' collides with a reserved HWM attribute"
            )));
        }
        Ok(Self {
            table_name: table_name.to_owned(),
            pk_attr: pk_attr.to_owned(),
            client,
        })
    }

    /// Deterministic DynamoDB partition key (`<log_origin>#<log_number>`) compatible
    /// with IAM `dynamodb:LeadingKeys` scoping.
    #[must_use]
    pub fn partition_key_value(log_origin: &str, log_number: u16) -> String {
        format!("{log_origin}#{log_number}")
    }

    fn key_map(&self, log_origin: &str, log_number: u16) -> DynamoItem {
        let mut key = DynamoItem::new();
        key.insert(
            self.pk_attr.clone(),
            dynamo_str(&Self::partition_key_value(log_origin, log_number)),
        );
        key
    }

    fn read_checked(
        &self,
        log_origin: &str,
        log_number: u16,
    ) -> Result<Option<HighWaterMark>, HwmError> {
        let pk_val = Self::partition_key_value(log_origin, log_number);
        let item = self
            .client
            .get_item(&self.table_name, &self.pk_attr, &pk_val)
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        match item {
            Some(attrs) => {
                let hwm = parse_item(&attrs)?;
                if hwm.log_origin != log_origin || hwm.log_number != log_number {
                    return Err(HwmError::InvalidState("DynamoDB HWM log identity mismatch"));
                }
                Ok(Some(hwm))
            }
            None => Ok(None),
        }
    }

    /// Atomically classifies a `ConditionalCheckFailedException` using the server's
    /// `ALL_OLD` item snapshot without a racy follow-up `GetItem`.
    fn classify_cas_failure_atomic(
        expected: &HighWaterMark,
        intended: &HighWaterMark,
        old_item: Option<DynamoItem>,
    ) -> Result<HighWaterMark, HwmError> {
        let Some(attrs) = old_item else {
            return Err(HwmError::InvalidState(
                "DynamoDB HWM item is absent during advance (possible item deletion rollback)",
            ));
        };
        let old = parse_item(&attrs)?;
        if old.log_origin != expected.log_origin || old.log_number != expected.log_number {
            return Err(HwmError::InvalidState(
                "DynamoDB HWM log identity mismatch on CAS failure",
            ));
        }
        if old.fencing_token != expected.fencing_token {
            return Err(HwmError::Fenced);
        }
        if old == *intended {
            // Our own intended write is already durably committed under our fence.
            return Ok(old);
        }
        if old.version < expected.version
            || old.size < expected.size
            || old.landmark_number < expected.landmark_number
            || old.landmark_tree_size < expected.landmark_tree_size
            || old.bundle_sequence < expected.bundle_sequence
        {
            return Err(HwmError::InvalidState(
                "DynamoDB HWM rolled back behind expected state",
            ));
        }
        Err(HwmError::Conflict)
    }

    fn cas_condition_expression(expected: &HighWaterMark) -> String {
        if expected.bundle_sequence == 0 {
            // Backwards-compatible with pre-bundle_sequence DynamoDB items where
            // the `bundle_sequence` attribute does not exist yet.
            "attribute_exists(#pk) AND #ft = :exp_fence \
             AND #ver = :exp_ver AND #sz = :exp_size AND #root = :exp_root \
             AND #lmn = :exp_lm AND #lmsz = :exp_lm_sz \
             AND (attribute_not_exists(#bseq) OR #bseq = :exp_bseq)"
                .to_owned()
        } else {
            "attribute_exists(#pk) AND #ft = :exp_fence \
             AND #ver = :exp_ver AND #sz = :exp_size AND #root = :exp_root \
             AND #lmn = :exp_lm AND #lmsz = :exp_lm_sz AND #bseq = :exp_bseq"
                .to_owned()
        }
    }
}

impl HighWaterMarkStore for DynamoDbHwmStore {
    fn read(&self, log_origin: &str, log_number: u16) -> Result<Option<HighWaterMark>, HwmError> {
        self.read_checked(log_origin, log_number)
    }

    fn acquire_fence(&self, log_origin: &str, log_number: u16) -> Result<HighWaterMark, HwmError> {
        for _ in 0..MAX_FENCE_ACQUIRE_RETRIES {
            let current = self.read_checked(log_origin, log_number)?;
            match current {
                None => {
                    // Atomic genesis creation via conditional UpdateItem (no PutItem required!).
                    let mut names = BTreeMap::new();
                    names.insert("#pk".to_owned(), self.pk_attr.clone());
                    names.insert("#vs".to_owned(), "version_schema".to_owned());
                    names.insert("#orig".to_owned(), "log_origin".to_owned());
                    names.insert("#lnum".to_owned(), "log_number".to_owned());
                    names.insert("#sz".to_owned(), "size".to_owned());
                    names.insert("#root".to_owned(), "root_b64".to_owned());
                    names.insert("#lmn".to_owned(), "landmark_number".to_owned());
                    names.insert("#lmsz".to_owned(), "landmark_tree_size".to_owned());
                    names.insert("#bseq".to_owned(), "bundle_sequence".to_owned());
                    names.insert("#ft".to_owned(), "fencing_token".to_owned());
                    names.insert("#ver".to_owned(), "version".to_owned());

                    let mut values = BTreeMap::new();
                    values.insert(":schema".to_owned(), dynamo_u64(HWM_SCHEMA_VERSION));
                    values.insert(":origin".to_owned(), dynamo_str(log_origin));
                    values.insert(":log_num".to_owned(), dynamo_u64(u64::from(log_number)));
                    values.insert(":zero".to_owned(), dynamo_u64(0));
                    values.insert(":one".to_owned(), dynamo_u64(1));
                    values.insert(
                        ":zero_root".to_owned(),
                        dynamo_str(&STANDARD.encode([0u8; 32])),
                    );

                    let req = DynamoUpdateRequest {
                        table_name: self.table_name.clone(),
                        key: self.key_map(log_origin, log_number),
                        update_expression: "SET #vs = :schema, #orig = :origin, #lnum = :log_num, \
                            #sz = :zero, #root = :zero_root, #lmn = :zero, #lmsz = :zero, \
                            #bseq = :zero, #ft = :one, #ver = :one"
                            .to_owned(),
                        condition_expression: "attribute_not_exists(#pk)".to_owned(),
                        expression_attribute_names: names,
                        expression_attribute_values: values,
                        return_values: "ALL_NEW",
                        return_values_on_condition_check_failure: Some("ALL_OLD"),
                    };
                    match self
                        .client
                        .update_item(&req)
                        .map_err(|err| HwmError::Backend(err.to_string()))?
                    {
                        DynamoUpdateOutcome::Updated(attrs) => {
                            let hwm = parse_item(&attrs)?;
                            if hwm.fencing_token != 1
                                || hwm.version != 1
                                || hwm.size != 0
                                || hwm.bundle_sequence != 0
                                || hwm.log_origin != log_origin
                                || hwm.log_number != log_number
                            {
                                return Err(HwmError::InvalidState(
                                    "DynamoDB genesis UpdateItem returned unexpected post-state",
                                ));
                            }
                            return Ok(hwm);
                        }
                        DynamoUpdateOutcome::ConditionalCheckFailed(_) => continue,
                    }
                }
                Some(cur) => {
                    let next_fence = cur
                        .fencing_token
                        .checked_add(1)
                        .ok_or(HwmError::InvalidState("HWM fencing_token overflow"))?;
                    let next_version = cur
                        .version
                        .checked_add(1)
                        .ok_or(HwmError::InvalidState("HWM version overflow"))?;

                    let mut names = BTreeMap::new();
                    names.insert("#pk".to_owned(), self.pk_attr.clone());
                    names.insert("#ft".to_owned(), "fencing_token".to_owned());
                    names.insert("#ver".to_owned(), "version".to_owned());

                    let mut values = BTreeMap::new();
                    values.insert(":cur_fence".to_owned(), dynamo_u64(cur.fencing_token));
                    values.insert(":cur_ver".to_owned(), dynamo_u64(cur.version));
                    values.insert(":next_fence".to_owned(), dynamo_u64(next_fence));
                    values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

                    let req = DynamoUpdateRequest {
                        table_name: self.table_name.clone(),
                        key: self.key_map(log_origin, log_number),
                        update_expression: "SET #ft = :next_fence, #ver = :next_ver".to_owned(),
                        condition_expression:
                            "attribute_exists(#pk) AND #ft = :cur_fence AND #ver = :cur_ver"
                                .to_owned(),
                        expression_attribute_names: names,
                        expression_attribute_values: values,
                        return_values: "ALL_NEW",
                        return_values_on_condition_check_failure: Some("ALL_OLD"),
                    };
                    match self
                        .client
                        .update_item(&req)
                        .map_err(|err| HwmError::Backend(err.to_string()))?
                    {
                        DynamoUpdateOutcome::Updated(attrs) => {
                            let hwm = parse_item(&attrs)?;
                            if hwm.fencing_token != next_fence || hwm.version != next_version {
                                return Err(HwmError::InvalidState(
                                    "DynamoDB acquire_fence returned unexpected post-state",
                                ));
                            }
                            return Ok(hwm);
                        }
                        DynamoUpdateOutcome::ConditionalCheckFailed(_) => continue,
                    }
                }
            }
        }
        Err(HwmError::Conflict)
    }

    fn advance(
        &self,
        expected: &HighWaterMark,
        next_size: u64,
        next_root: [u8; 32],
    ) -> Result<HighWaterMark, HwmError> {
        if next_size < expected.size {
            return Err(HwmError::Rollback);
        }
        if next_size == expected.size && next_root != expected.root {
            return Err(HwmError::Rollback);
        }
        if next_size == 0 && next_root != [0u8; 32] {
            return Err(HwmError::InvalidState(
                "HWM at size 0 must have zeroed root",
            ));
        }
        let next_version = expected
            .version
            .checked_add(1)
            .ok_or(HwmError::InvalidState("HWM version overflow"))?;

        let intended = HighWaterMark {
            size: next_size,
            root: next_root,
            version: next_version,
            ..expected.clone()
        };

        let mut names = BTreeMap::new();
        names.insert("#pk".to_owned(), self.pk_attr.clone());
        names.insert("#sz".to_owned(), "size".to_owned());
        names.insert("#root".to_owned(), "root_b64".to_owned());
        names.insert("#lmn".to_owned(), "landmark_number".to_owned());
        names.insert("#lmsz".to_owned(), "landmark_tree_size".to_owned());
        names.insert("#bseq".to_owned(), "bundle_sequence".to_owned());
        names.insert("#ft".to_owned(), "fencing_token".to_owned());
        names.insert("#ver".to_owned(), "version".to_owned());

        let mut values = BTreeMap::new();
        values.insert(":exp_fence".to_owned(), dynamo_u64(expected.fencing_token));
        values.insert(":exp_ver".to_owned(), dynamo_u64(expected.version));
        values.insert(":exp_size".to_owned(), dynamo_u64(expected.size));
        values.insert(
            ":exp_root".to_owned(),
            dynamo_str(&STANDARD.encode(expected.root)),
        );
        values.insert(":exp_lm".to_owned(), dynamo_u64(expected.landmark_number));
        values.insert(
            ":exp_lm_sz".to_owned(),
            dynamo_u64(expected.landmark_tree_size),
        );
        values.insert(":exp_bseq".to_owned(), dynamo_u64(expected.bundle_sequence));
        values.insert(":next_size".to_owned(), dynamo_u64(next_size));
        values.insert(
            ":next_root".to_owned(),
            dynamo_str(&STANDARD.encode(next_root)),
        );
        values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

        let req = DynamoUpdateRequest {
            table_name: self.table_name.clone(),
            key: self.key_map(&expected.log_origin, expected.log_number),
            update_expression: "SET #sz = :next_size, #root = :next_root, #ver = :next_ver"
                .to_owned(),
            condition_expression: Self::cas_condition_expression(expected),
            expression_attribute_names: names,
            expression_attribute_values: values,
            return_values: "ALL_NEW",
            return_values_on_condition_check_failure: Some("ALL_OLD"),
        };

        match self
            .client
            .update_item(&req)
            .map_err(|err| HwmError::Backend(err.to_string()))?
        {
            DynamoUpdateOutcome::Updated(attrs) => {
                let updated = parse_item(&attrs)?;
                if updated != intended {
                    return Err(HwmError::InvalidState(
                        "DynamoDB advance returned unexpected post-state",
                    ));
                }
                Ok(updated)
            }
            DynamoUpdateOutcome::ConditionalCheckFailed(old_item) => {
                Self::classify_cas_failure_atomic(expected, &intended, old_item)
            }
        }
    }

    fn advance_landmark(
        &self,
        expected: &HighWaterMark,
        next_landmark_number: u64,
        next_landmark_tree_size: u64,
    ) -> Result<HighWaterMark, HwmError> {
        if next_landmark_number < expected.landmark_number
            || next_landmark_tree_size < expected.landmark_tree_size
        {
            return Err(HwmError::Rollback);
        }
        if next_landmark_number == expected.landmark_number
            && next_landmark_tree_size != expected.landmark_tree_size
        {
            return Err(HwmError::Rollback);
        }
        if next_landmark_number == 0 && next_landmark_tree_size != 0 {
            return Err(HwmError::InvalidState(
                "HWM at landmark 0 must have zero landmark_tree_size",
            ));
        }
        if next_landmark_tree_size > expected.size {
            return Err(HwmError::InvalidState(
                "HWM landmark_tree_size exceeds checkpoint size",
            ));
        }
        let next_version = expected
            .version
            .checked_add(1)
            .ok_or(HwmError::InvalidState("HWM version overflow"))?;

        let intended = HighWaterMark {
            landmark_number: next_landmark_number,
            landmark_tree_size: next_landmark_tree_size,
            version: next_version,
            ..expected.clone()
        };

        let mut names = BTreeMap::new();
        names.insert("#pk".to_owned(), self.pk_attr.clone());
        names.insert("#sz".to_owned(), "size".to_owned());
        names.insert("#root".to_owned(), "root_b64".to_owned());
        names.insert("#lmn".to_owned(), "landmark_number".to_owned());
        names.insert("#lmsz".to_owned(), "landmark_tree_size".to_owned());
        names.insert("#bseq".to_owned(), "bundle_sequence".to_owned());
        names.insert("#ft".to_owned(), "fencing_token".to_owned());
        names.insert("#ver".to_owned(), "version".to_owned());

        let mut values = BTreeMap::new();
        values.insert(":exp_fence".to_owned(), dynamo_u64(expected.fencing_token));
        values.insert(":exp_ver".to_owned(), dynamo_u64(expected.version));
        values.insert(":exp_size".to_owned(), dynamo_u64(expected.size));
        values.insert(
            ":exp_root".to_owned(),
            dynamo_str(&STANDARD.encode(expected.root)),
        );
        values.insert(":exp_lm".to_owned(), dynamo_u64(expected.landmark_number));
        values.insert(
            ":exp_lm_sz".to_owned(),
            dynamo_u64(expected.landmark_tree_size),
        );
        values.insert(":exp_bseq".to_owned(), dynamo_u64(expected.bundle_sequence));
        values.insert(":next_lm".to_owned(), dynamo_u64(next_landmark_number));
        values.insert(
            ":next_lm_sz".to_owned(),
            dynamo_u64(next_landmark_tree_size),
        );
        values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

        let req = DynamoUpdateRequest {
            table_name: self.table_name.clone(),
            key: self.key_map(&expected.log_origin, expected.log_number),
            update_expression: "SET #lmn = :next_lm, #lmsz = :next_lm_sz, #ver = :next_ver"
                .to_owned(),
            condition_expression: Self::cas_condition_expression(expected),
            expression_attribute_names: names,
            expression_attribute_values: values,
            return_values: "ALL_NEW",
            return_values_on_condition_check_failure: Some("ALL_OLD"),
        };

        match self
            .client
            .update_item(&req)
            .map_err(|err| HwmError::Backend(err.to_string()))?
        {
            DynamoUpdateOutcome::Updated(attrs) => {
                let updated = parse_item(&attrs)?;
                if updated != intended {
                    return Err(HwmError::InvalidState(
                        "DynamoDB advance_landmark returned unexpected post-state",
                    ));
                }
                Ok(updated)
            }
            DynamoUpdateOutcome::ConditionalCheckFailed(old_item) => {
                Self::classify_cas_failure_atomic(expected, &intended, old_item)
            }
        }
    }

    fn advance_bundle_sequence(
        &self,
        expected: &HighWaterMark,
        next_bundle_sequence: u64,
    ) -> Result<HighWaterMark, HwmError> {
        if next_bundle_sequence <= expected.bundle_sequence {
            return Err(HwmError::Rollback);
        }
        let next_version = expected
            .version
            .checked_add(1)
            .ok_or(HwmError::InvalidState("HWM version overflow"))?;

        let intended = HighWaterMark {
            bundle_sequence: next_bundle_sequence,
            version: next_version,
            ..expected.clone()
        };

        let mut names = BTreeMap::new();
        names.insert("#pk".to_owned(), self.pk_attr.clone());
        names.insert("#sz".to_owned(), "size".to_owned());
        names.insert("#root".to_owned(), "root_b64".to_owned());
        names.insert("#lmn".to_owned(), "landmark_number".to_owned());
        names.insert("#lmsz".to_owned(), "landmark_tree_size".to_owned());
        names.insert("#bseq".to_owned(), "bundle_sequence".to_owned());
        names.insert("#ft".to_owned(), "fencing_token".to_owned());
        names.insert("#ver".to_owned(), "version".to_owned());

        let mut values = BTreeMap::new();
        values.insert(":exp_fence".to_owned(), dynamo_u64(expected.fencing_token));
        values.insert(":exp_ver".to_owned(), dynamo_u64(expected.version));
        values.insert(":exp_size".to_owned(), dynamo_u64(expected.size));
        values.insert(
            ":exp_root".to_owned(),
            dynamo_str(&STANDARD.encode(expected.root)),
        );
        values.insert(":exp_lm".to_owned(), dynamo_u64(expected.landmark_number));
        values.insert(
            ":exp_lm_sz".to_owned(),
            dynamo_u64(expected.landmark_tree_size),
        );
        values.insert(":exp_bseq".to_owned(), dynamo_u64(expected.bundle_sequence));
        values.insert(":next_bseq".to_owned(), dynamo_u64(next_bundle_sequence));
        values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

        let req = DynamoUpdateRequest {
            table_name: self.table_name.clone(),
            key: self.key_map(&expected.log_origin, expected.log_number),
            update_expression: "SET #bseq = :next_bseq, #ver = :next_ver".to_owned(),
            condition_expression: Self::cas_condition_expression(expected),
            expression_attribute_names: names,
            expression_attribute_values: values,
            return_values: "ALL_NEW",
            return_values_on_condition_check_failure: Some("ALL_OLD"),
        };

        match self
            .client
            .update_item(&req)
            .map_err(|err| HwmError::Backend(err.to_string()))?
        {
            DynamoUpdateOutcome::Updated(attrs) => {
                let updated = parse_item(&attrs)?;
                if updated != intended {
                    return Err(HwmError::InvalidState(
                        "DynamoDB advance_bundle_sequence returned unexpected post-state",
                    ));
                }
                Ok(updated)
            }
            DynamoUpdateOutcome::ConditionalCheckFailed(old_item) => {
                Self::classify_cas_failure_atomic(expected, &intended, old_item)
            }
        }
    }
}

fn parse_item(item: &DynamoItem) -> Result<HighWaterMark, HwmError> {
    let schema = get_dynamo_u64(item, "version_schema")
        .ok_or(HwmError::InvalidState("missing HWM version_schema"))?;
    if schema != HWM_SCHEMA_VERSION {
        return Err(HwmError::InvalidState("unsupported HWM schema version"));
    }
    let log_origin = get_dynamo_str(item, "log_origin")
        .ok_or(HwmError::InvalidState("missing HWM log_origin"))?
        .to_owned();
    let log_num_u64 = get_dynamo_u64(item, "log_number")
        .ok_or(HwmError::InvalidState("missing HWM log_number"))?;
    let log_number =
        u16::try_from(log_num_u64).map_err(|_| HwmError::InvalidState("invalid HWM log_number"))?;
    let size = get_dynamo_u64(item, "size").ok_or(HwmError::InvalidState("missing HWM size"))?;
    let root_b64 =
        get_dynamo_str(item, "root_b64").ok_or(HwmError::InvalidState("missing HWM root_b64"))?;
    let decoded = STANDARD
        .decode(root_b64)
        .map_err(|_| HwmError::InvalidState("invalid HWM root base64"))?;
    let root: [u8; 32] = decoded
        .try_into()
        .map_err(|_| HwmError::InvalidState("HWM root must be 32 bytes"))?;
    let landmark_number = get_dynamo_u64(item, "landmark_number")
        .ok_or(HwmError::InvalidState("missing HWM landmark_number"))?;
    let landmark_tree_size = get_dynamo_u64(item, "landmark_tree_size")
        .ok_or(HwmError::InvalidState("missing HWM landmark_tree_size"))?;
    let bundle_sequence = if item.contains_key("bundle_sequence") {
        get_dynamo_u64(item, "bundle_sequence")
            .ok_or(HwmError::InvalidState("invalid HWM bundle_sequence"))?
    } else {
        0
    };
    let fencing_token = get_dynamo_u64(item, "fencing_token")
        .ok_or(HwmError::InvalidState("missing HWM fencing_token"))?;
    let version =
        get_dynamo_u64(item, "version").ok_or(HwmError::InvalidState("missing HWM version"))?;

    if size == 0 && root != [0u8; 32] {
        return Err(HwmError::InvalidState(
            "HWM at size 0 must have zeroed root",
        ));
    }
    if landmark_number == 0 && landmark_tree_size != 0 {
        return Err(HwmError::InvalidState(
            "HWM at landmark 0 must have zero landmark_tree_size",
        ));
    }
    if landmark_tree_size > size {
        return Err(HwmError::InvalidState(
            "HWM landmark_tree_size exceeds checkpoint size",
        ));
    }
    Ok(HighWaterMark {
        log_origin,
        log_number,
        size,
        root,
        landmark_number,
        landmark_tree_size,
        bundle_sequence,
        fencing_token,
        version,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use arkavo_aws::{AwsError, AwsHttpResponse, AwsJsonTransport};
    use serde_json::Value;

    /// Faithful in-memory conditional DynamoDB mock enforcing `ConsistentRead`,
    /// `ReturnValuesOnConditionCheckFailure = "ALL_OLD"`, aliased attributes,
    /// `attribute_not_exists`, `attribute_exists`, and equality CAS expressions.
    struct MockDynamoTransport {
        items: Mutex<HashMap<String, DynamoItem>>,
    }

    impl MockDynamoTransport {
        fn new() -> Self {
            Self {
                items: Mutex::new(HashMap::new()),
            }
        }

        fn delete_pk(&self, pk: &str) {
            self.items.lock().expect("lock").remove(pk);
        }

        fn overwrite_item(&self, pk: &str, item: DynamoItem) {
            self.items.lock().expect("lock").insert(pk.to_owned(), item);
        }
    }

    impl AwsJsonTransport for MockDynamoTransport {
        fn post_json(
            &self,
            service: &str,
            target: &str,
            content_type: &str,
            body: &[u8],
        ) -> Result<AwsHttpResponse, AwsError> {
            assert_eq!(service, "dynamodb");
            assert_eq!(content_type, "application/x-amz-json-1.0");
            let req: Value = serde_json::from_slice(body).expect("json");
            let pk = req["Key"]["pk"]["S"].as_str().expect("pk").to_owned();

            match target {
                "DynamoDB_20120810.GetItem" => {
                    assert_eq!(req["ConsistentRead"], Value::Bool(true));
                    let guard = self.items.lock().expect("lock");
                    let resp = match guard.get(&pk) {
                        Some(item) => serde_json::json!({ "Item": item }),
                        None => serde_json::json!({}),
                    };
                    Ok(AwsHttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&resp).expect("resp"),
                    })
                }
                "DynamoDB_20120810.UpdateItem" => {
                    assert_eq!(req["ReturnValuesOnConditionCheckFailure"], "ALL_OLD");
                    let cond = req["ConditionExpression"].as_str().expect("cond");
                    let names = req
                        .get("ExpressionAttributeNames")
                        .and_then(|v| v.as_object())
                        .expect("all attributes must be aliased");
                    let vals = req["ExpressionAttributeValues"].as_object().expect("vals");
                    let resolve_attr = |tok: &str| -> String {
                        assert!(
                            tok.starts_with('#'),
                            "attribute token '{tok}' must be aliased via ExpressionAttributeNames"
                        );
                        names
                            .get(tok)
                            .and_then(|v| v.as_str())
                            .expect("alias present")
                            .to_owned()
                    };

                    let eval_atom = |atom: &str, existing: Option<&DynamoItem>| -> bool {
                        let c = atom.trim();
                        if let Some(inner) = c
                            .strip_prefix("attribute_not_exists(")
                            .and_then(|s| s.strip_suffix(')'))
                        {
                            let attr = resolve_attr(inner.trim());
                            existing.is_none_or(|it| !it.contains_key(&attr))
                        } else if let Some(inner) = c
                            .strip_prefix("attribute_exists(")
                            .and_then(|s| s.strip_suffix(')'))
                        {
                            let attr = resolve_attr(inner.trim());
                            existing.is_some_and(|it| it.contains_key(&attr))
                        } else if let Some((lhs, rhs)) = c.split_once(" = ") {
                            let attr = resolve_attr(lhs.trim());
                            let exp_val = vals.get(rhs.trim()).expect("val");
                            existing.and_then(|it| it.get(&attr)) == Some(exp_val)
                        } else {
                            false
                        }
                    };

                    let mut guard = self.items.lock().expect("lock");
                    let existing = guard.get(&pk);
                    let ok = cond.split(" AND ").all(|clause| {
                        let c = clause.trim();
                        if let Some(inner) = c.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                            inner.split(" OR ").any(|alt| eval_atom(alt, existing))
                        } else {
                            eval_atom(c, existing)
                        }
                    });
                    if !ok {
                        let err_body = match existing {
                            Some(old) => serde_json::json!({
                                "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                                "message": "condition failed",
                                "Item": old
                            }),
                            None => serde_json::json!({
                                "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                                "message": "condition failed"
                            }),
                        };
                        return Ok(AwsHttpResponse {
                            status: 400,
                            body: serde_json::to_vec(&err_body).expect("err"),
                        });
                    }

                    let mut item = existing.cloned().unwrap_or_else(|| {
                        let mut m = DynamoItem::new();
                        m.insert("pk".to_owned(), dynamo_str(&pk));
                        m
                    });
                    let update_expr = req["UpdateExpression"]
                        .as_str()
                        .expect("update")
                        .strip_prefix("SET ")
                        .expect("SET");
                    for assign in update_expr.split(',') {
                        let (lhs, rhs) = assign.split_once('=').expect("=");
                        let attr = resolve_attr(lhs.trim());
                        let val = vals.get(rhs.trim()).expect("val").clone();
                        item.insert(attr, val);
                    }
                    guard.insert(pk, item.clone());
                    let resp = serde_json::json!({ "Attributes": item });
                    Ok(AwsHttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&resp).expect("resp"),
                    })
                }
                other => Err(AwsError::Protocol(format!(
                    "unexpected DynamoDB target {other}"
                ))),
            }
        }
    }

    #[test]
    fn rejects_partition_key_colliding_with_data_attribute() {
        let mock = Arc::new(MockDynamoTransport::new());
        assert!(
            DynamoDbHwmStore::with_client(
                "mtc-hwm",
                Some("version"),
                DynamoDbClient::with_transport(mock.clone())
            )
            .is_err()
        );
        assert!(
            DynamoDbHwmStore::with_client(
                "mtc-hwm",
                Some("bundle_sequence"),
                DynamoDbClient::with_transport(mock)
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_genesis_fencing_advance_landmark_rollback_and_deleted_item() {
        let mock = Arc::new(MockDynamoTransport::new());
        let store = DynamoDbHwmStore::with_client(
            "mtc-hwm",
            None,
            DynamoDbClient::with_transport(mock.clone()),
        )
        .expect("store");
        let origin = "oid/1.3.6.1.4.1.55555.1001.0.1";
        let pk = DynamoDbHwmStore::partition_key_value(origin, 1);

        // 1. Empty -> read returns None; acquire_fence creates genesis via UpdateItem
        assert!(store.read(origin, 1).expect("read").is_none());
        let w1 = store.acquire_fence(origin, 1).expect("fence1");
        assert_eq!(w1.fencing_token, 1);
        assert_eq!(w1.version, 1);
        assert_eq!(w1.size, 0);

        // 2. Advance checkpoint and landmark under writer 1
        let root1 = [0x11u8; 32];
        let w1_prev = w1.clone();
        let w1 = store.advance(&w1, 10, root1).expect("advance 10");
        assert_eq!(w1.size, 10);
        assert_eq!(w1.root, root1);
        assert_eq!(w1.version, 2);

        // 2b. Replaying the exact intended advance recognizes ALL_OLD == intended post-state!
        let replay_ok = store
            .advance(&w1_prev, 10, root1)
            .expect("idempotent post-state");
        assert_eq!(replay_ok, w1);

        let w1 = store.advance_landmark(&w1, 1, 10).expect("advance lm 1");
        assert_eq!(w1.landmark_number, 1);
        assert_eq!(w1.landmark_tree_size, 10);

        // 3. Rollback and same-size equivocation fail closed before touching DynamoDB
        assert!(matches!(
            store.advance(&w1, 9, root1),
            Err(HwmError::Rollback)
        ));
        assert!(matches!(
            store.advance(&w1, 10, [0x22u8; 32]),
            Err(HwmError::Rollback)
        ));

        // 4. Writer 2 acquires higher fence -> writer 1 is permanently fenced out via ALL_OLD
        let w2 = store.acquire_fence(origin, 1).expect("fence2");
        assert_eq!(w2.fencing_token, 2);
        assert_eq!(w2.size, 10);
        assert!(matches!(
            store.advance(&w1, 11, [0x33u8; 32]),
            Err(HwmError::Fenced)
        ));
        assert!(matches!(
            store.advance_landmark(&w1, 2, 10),
            Err(HwmError::Fenced)
        ));

        // 5. Writer 2 advances cleanly
        let w2 = store.advance(&w2, 11, [0x33u8; 32]).expect("w2 advance");
        assert_eq!(w2.size, 11);

        // 5b. Simulated PITR/table rollback (remote version/size lower than expected under same fence):
        let mut rolled_back = DynamoItem::new();
        rolled_back.insert("pk".to_owned(), dynamo_str(&pk));
        rolled_back.insert("version_schema".to_owned(), dynamo_u64(1));
        rolled_back.insert("log_origin".to_owned(), dynamo_str(origin));
        rolled_back.insert("log_number".to_owned(), dynamo_u64(1));
        rolled_back.insert("size".to_owned(), dynamo_u64(5));
        rolled_back.insert(
            "root_b64".to_owned(),
            dynamo_str(&STANDARD.encode([0x55u8; 32])),
        );
        rolled_back.insert("landmark_number".to_owned(), dynamo_u64(0));
        rolled_back.insert("landmark_tree_size".to_owned(), dynamo_u64(0));
        rolled_back.insert("fencing_token".to_owned(), dynamo_u64(w2.fencing_token));
        rolled_back.insert("version".to_owned(), dynamo_u64(1));
        mock.overwrite_item(&pk, rolled_back);
        assert!(matches!(
            store.advance(&w2, 12, [0x44u8; 32]),
            Err(HwmError::InvalidState(_))
        ));

        // 6. Deleted DynamoDB item is detected as InvalidState rollback vector (never silently recreated!)
        mock.delete_pk(&pk);
        assert!(matches!(
            store.advance(&w2, 12, [0x44u8; 32]),
            Err(HwmError::InvalidState(_))
        ));
    }

    #[test]
    fn issuance_log_with_dynamodb_hwm_refuses_deleted_item_on_restart() {
        use crate::identity::CaIdentity;
        use crate::log::IssuanceLog;
        use crate::signer::{SignerRole, SoftwareSigner};
        use arkavo_ca_api::{MlDsaKey, MlDsaLevel};

        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("log");
        let key_path = dir.path().join("ca.key");
        MlDsaKey::generate(MlDsaLevel::L44)
            .expect("gen")
            .write_pem_file(&key_path)
            .expect("write");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &key_path).expect("signer");
        let id = CaIdentity::new("55555.1001", "55555.1002", 1).expect("id");

        let mock = Arc::new(MockDynamoTransport::new());
        let store = Arc::new(
            DynamoDbHwmStore::with_client(
                "mtc-hwm",
                None,
                DynamoDbClient::with_transport(mock.clone()),
            )
            .expect("store"),
        );

        let mut log = IssuanceLog::open_with_identity_and_hwm(
            &log_dir,
            &signer,
            id.clone(),
            Some(store.clone()),
        )
        .expect("open genesis");
        let entry = mtc::MtcLogEntry {
            extensions: Vec::new(),
            body: mtc::MtcLogEntryBody::Null,
        };
        let _ = log.append(&entry).expect("append");
        let cp = log.checkpoint(&signer).expect("checkpoint");
        assert_eq!(cp.size, 1);
        drop(log);

        let log2 = IssuanceLog::open_with_identity_and_hwm(
            &log_dir,
            &signer,
            id.clone(),
            Some(store.clone()),
        )
        .expect("reopen matching");
        assert_eq!(log2.size(), 1);
        drop(log2);

        mock.delete_pk(&DynamoDbHwmStore::partition_key_value(id.log_origin(), 1));
        assert!(
            IssuanceLog::open_with_identity_and_hwm(&log_dir, &signer, id, Some(store)).is_err()
        );
    }

    #[test]
    fn dynamodb_hwm_advances_bundle_sequence_and_upgrades_legacy_items() {
        let mock = Arc::new(MockDynamoTransport::new());
        let store = DynamoDbHwmStore::with_client(
            "mtc-hwm",
            None,
            DynamoDbClient::with_transport(mock.clone()),
        )
        .expect("store");
        let origin = "oid/1.3.6.1.4.1.55555.1001.0.1";
        let pk = DynamoDbHwmStore::partition_key_value(origin, 1);

        // Seed a legacy DynamoDB item WITHOUT the `bundle_sequence` attribute.
        let mut legacy = DynamoItem::new();
        legacy.insert("pk".to_owned(), dynamo_str(&pk));
        legacy.insert("version_schema".to_owned(), dynamo_u64(1));
        legacy.insert("log_origin".to_owned(), dynamo_str(origin));
        legacy.insert("log_number".to_owned(), dynamo_u64(1));
        legacy.insert("size".to_owned(), dynamo_u64(3));
        legacy.insert(
            "root_b64".to_owned(),
            dynamo_str(&STANDARD.encode([0x33u8; 32])),
        );
        legacy.insert("landmark_number".to_owned(), dynamo_u64(1));
        legacy.insert("landmark_tree_size".to_owned(), dynamo_u64(3));
        legacy.insert("fencing_token".to_owned(), dynamo_u64(1));
        legacy.insert("version".to_owned(), dynamo_u64(4));
        mock.overwrite_item(&pk, legacy);

        // Legacy item reads cleanly with bundle_sequence == 0.
        let read = store.read(origin, 1).expect("read").expect("present");
        assert_eq!(read.bundle_sequence, 0);

        // acquire_fence, advance, and advance_landmark all work on legacy items lacking `bundle_sequence`.
        let w1 = store.acquire_fence(origin, 1).expect("fence");
        assert_eq!(w1.fencing_token, 2);
        assert_eq!(w1.bundle_sequence, 0);
        let w1 = store.advance(&w1, 4, [0x44u8; 32]).expect("advance legacy");
        assert_eq!(w1.bundle_sequence, 0);
        let w1 = store
            .advance_landmark(&w1, 2, 4)
            .expect("advance_landmark legacy");
        assert_eq!(w1.bundle_sequence, 0);

        // First advance_bundle_sequence upgrades the legacy item in place.
        assert!(matches!(
            store.advance_bundle_sequence(&w1, 0),
            Err(HwmError::Rollback)
        ));
        let before_bseq = w1.clone();
        let w1 = store
            .advance_bundle_sequence(&w1, 500)
            .expect("advance bseq 500");
        assert_eq!(w1.bundle_sequence, 500);

        // Replaying the exact intended advance_bundle_sequence succeeds idempotently via ALL_OLD.
        let replay = store
            .advance_bundle_sequence(&before_bseq, 500)
            .expect("idempotent replay");
        assert_eq!(replay, w1);

        // Non-increasing sequence fails closed with Rollback.
        assert!(matches!(
            store.advance_bundle_sequence(&w1, 500),
            Err(HwmError::Rollback)
        ));
        assert!(matches!(
            store.advance_bundle_sequence(&w1, 499),
            Err(HwmError::Rollback)
        ));

        // New writer inherits bundle_sequence and fences out writer 1.
        let w2 = store.acquire_fence(origin, 1).expect("fence 3");
        assert_eq!(w2.fencing_token, 3);
        assert_eq!(w2.bundle_sequence, 500);
        assert!(matches!(
            store.advance_bundle_sequence(&w1, 501),
            Err(HwmError::Fenced)
        ));

        // Writer 2 advances cleanly.
        let w2 = store
            .advance_bundle_sequence(&w2, 501)
            .expect("w2 advance bseq");
        assert_eq!(w2.bundle_sequence, 501);

        // PITR rollback of bundle_sequence under the same fence is detected as InvalidState.
        let mut rolled_back = DynamoItem::new();
        rolled_back.insert("pk".to_owned(), dynamo_str(&pk));
        rolled_back.insert("version_schema".to_owned(), dynamo_u64(1));
        rolled_back.insert("log_origin".to_owned(), dynamo_str(origin));
        rolled_back.insert("log_number".to_owned(), dynamo_u64(1));
        rolled_back.insert("size".to_owned(), dynamo_u64(4));
        rolled_back.insert(
            "root_b64".to_owned(),
            dynamo_str(&STANDARD.encode([0x44u8; 32])),
        );
        rolled_back.insert("landmark_number".to_owned(), dynamo_u64(2));
        rolled_back.insert("landmark_tree_size".to_owned(), dynamo_u64(4));
        rolled_back.insert("bundle_sequence".to_owned(), dynamo_u64(400));
        rolled_back.insert("fencing_token".to_owned(), dynamo_u64(w2.fencing_token));
        rolled_back.insert("version".to_owned(), dynamo_u64(w2.version));
        mock.overwrite_item(&pk, rolled_back);
        assert!(matches!(
            store.advance_bundle_sequence(&w2, 502),
            Err(HwmError::InvalidState(_))
        ));

        // Corrupt non-numeric bundle_sequence attribute fails closed on read.
        let mut corrupt = DynamoItem::new();
        corrupt.insert("pk".to_owned(), dynamo_str(&pk));
        corrupt.insert("version_schema".to_owned(), dynamo_u64(1));
        corrupt.insert("log_origin".to_owned(), dynamo_str(origin));
        corrupt.insert("log_number".to_owned(), dynamo_u64(1));
        corrupt.insert("size".to_owned(), dynamo_u64(4));
        corrupt.insert(
            "root_b64".to_owned(),
            dynamo_str(&STANDARD.encode([0x44u8; 32])),
        );
        corrupt.insert("landmark_number".to_owned(), dynamo_u64(2));
        corrupt.insert("landmark_tree_size".to_owned(), dynamo_u64(4));
        corrupt.insert("bundle_sequence".to_owned(), dynamo_str("not-a-u64"));
        corrupt.insert("fencing_token".to_owned(), dynamo_u64(w2.fencing_token));
        corrupt.insert("version".to_owned(), dynamo_u64(w2.version));
        mock.overwrite_item(&pk, corrupt);
        assert!(matches!(
            store.read(origin, 1),
            Err(HwmError::InvalidState(_))
        ));
    }
}
