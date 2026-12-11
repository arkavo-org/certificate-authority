//! Native Amazon DynamoDB fenced CAS high-water mark store (`[hwm_dynamodb]`).
//!
//! Implements [`HighWaterMarkStore`] using ONLY strongly consistent `GetItem`
//! (`ConsistentRead: true`) and conditional `UpdateItem` so the CA's IAM role
//! can explicitly deny `PutItem`, `DeleteItem`, `BatchWriteItem`, `UpdateTable`,
//! and `Restore*` while scoping access to `dynamodb:LeadingKeys`.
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

use crate::hwm::{HighWaterMark, HighWaterMarkStore, HwmError};

const DEFAULT_PK_ATTR: &str = "pk";
const HWM_SCHEMA_VERSION: u64 = 1;
const MAX_FENCE_ACQUIRE_RETRIES: usize = 8;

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
    /// Optional custom PEM CA bundle overriding embedded Amazon Trust Services roots.
    #[serde(default)]
    pub ca_bundle: Option<PathBuf>,
    /// Optional request timeout in seconds (default `15`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Explicit opt-in allowing static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`
    /// env vars when EKS Pod Identity is absent (for local `kind`/dev testing only;
    /// IMDS fallback is always disabled).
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
    /// Fails closed if `table_name`, `partition_key_attr`, `region`, `endpoint_url`,
    /// or credentials are invalid.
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
    /// Fails if `table_name` or `pk_attr` is empty/invalid.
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

    fn classify_cas_failure(&self, expected: &HighWaterMark) -> HwmError {
        match self.read_checked(&expected.log_origin, expected.log_number) {
            Ok(None) => HwmError::InvalidState(
                "DynamoDB HWM item is absent during advance (possible item deletion rollback)",
            ),
            Ok(Some(fresh)) if fresh.fencing_token != expected.fencing_token => HwmError::Fenced,
            Ok(Some(_)) => HwmError::Conflict,
            Err(err) => err,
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
                    names.insert("#sz".to_owned(), "size".to_owned());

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
                        update_expression: "SET version_schema = :schema, log_origin = :origin, \
                            log_number = :log_num, #sz = :zero, root_b64 = :zero_root, \
                            landmark_number = :zero, landmark_tree_size = :zero, \
                            fencing_token = :one, version = :one"
                            .to_owned(),
                        condition_expression: "attribute_not_exists(#pk)".to_owned(),
                        expression_attribute_names: names,
                        expression_attribute_values: values,
                        return_values: "ALL_NEW",
                    };
                    match self
                        .client
                        .update_item(&req)
                        .map_err(|err| HwmError::Backend(err.to_string()))?
                    {
                        DynamoUpdateOutcome::Updated(attrs) => return parse_item(&attrs),
                        DynamoUpdateOutcome::ConditionalCheckFailed => continue,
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

                    let mut values = BTreeMap::new();
                    values.insert(":cur_fence".to_owned(), dynamo_u64(cur.fencing_token));
                    values.insert(":cur_ver".to_owned(), dynamo_u64(cur.version));
                    values.insert(":next_fence".to_owned(), dynamo_u64(next_fence));
                    values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

                    let req = DynamoUpdateRequest {
                        table_name: self.table_name.clone(),
                        key: self.key_map(log_origin, log_number),
                        update_expression: "SET fencing_token = :next_fence, version = :next_ver"
                            .to_owned(),
                        condition_expression:
                            "attribute_exists(#pk) AND fencing_token = :cur_fence AND version = :cur_ver"
                                .to_owned(),
                        expression_attribute_names: names,
                        expression_attribute_values: values,
                        return_values: "ALL_NEW",
                    };
                    match self
                        .client
                        .update_item(&req)
                        .map_err(|err| HwmError::Backend(err.to_string()))?
                    {
                        DynamoUpdateOutcome::Updated(attrs) => return parse_item(&attrs),
                        DynamoUpdateOutcome::ConditionalCheckFailed => continue,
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

        let mut names = BTreeMap::new();
        names.insert("#pk".to_owned(), self.pk_attr.clone());
        names.insert("#sz".to_owned(), "size".to_owned());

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
        values.insert(":next_size".to_owned(), dynamo_u64(next_size));
        values.insert(
            ":next_root".to_owned(),
            dynamo_str(&STANDARD.encode(next_root)),
        );
        values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

        let req = DynamoUpdateRequest {
            table_name: self.table_name.clone(),
            key: self.key_map(&expected.log_origin, expected.log_number),
            update_expression: "SET #sz = :next_size, root_b64 = :next_root, version = :next_ver"
                .to_owned(),
            condition_expression: "attribute_exists(#pk) AND fencing_token = :exp_fence \
                AND version = :exp_ver AND #sz = :exp_size AND root_b64 = :exp_root \
                AND landmark_number = :exp_lm AND landmark_tree_size = :exp_lm_sz"
                .to_owned(),
            expression_attribute_names: names,
            expression_attribute_values: values,
            return_values: "ALL_NEW",
        };

        match self
            .client
            .update_item(&req)
            .map_err(|err| HwmError::Backend(err.to_string()))?
        {
            DynamoUpdateOutcome::Updated(attrs) => parse_item(&attrs),
            DynamoUpdateOutcome::ConditionalCheckFailed => Err(self.classify_cas_failure(expected)),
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

        let mut names = BTreeMap::new();
        names.insert("#pk".to_owned(), self.pk_attr.clone());
        names.insert("#sz".to_owned(), "size".to_owned());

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
        values.insert(":next_lm".to_owned(), dynamo_u64(next_landmark_number));
        values.insert(
            ":next_lm_sz".to_owned(),
            dynamo_u64(next_landmark_tree_size),
        );
        values.insert(":next_ver".to_owned(), dynamo_u64(next_version));

        let req = DynamoUpdateRequest {
            table_name: self.table_name.clone(),
            key: self.key_map(&expected.log_origin, expected.log_number),
            update_expression: "SET landmark_number = :next_lm, \
                landmark_tree_size = :next_lm_sz, version = :next_ver"
                .to_owned(),
            condition_expression: "attribute_exists(#pk) AND fencing_token = :exp_fence \
                AND version = :exp_ver AND #sz = :exp_size AND root_b64 = :exp_root \
                AND landmark_number = :exp_lm AND landmark_tree_size = :exp_lm_sz"
                .to_owned(),
            expression_attribute_names: names,
            expression_attribute_values: values,
            return_values: "ALL_NEW",
        };

        match self
            .client
            .update_item(&req)
            .map_err(|err| HwmError::Backend(err.to_string()))?
        {
            DynamoUpdateOutcome::Updated(attrs) => parse_item(&attrs),
            DynamoUpdateOutcome::ConditionalCheckFailed => Err(self.classify_cas_failure(expected)),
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
    let landmark_number = get_dynamo_u64(item, "landmark_number").unwrap_or(0);
    let landmark_tree_size = get_dynamo_u64(item, "landmark_tree_size").unwrap_or(0);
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
                    let cond = req["ConditionExpression"].as_str().expect("cond");
                    let names = req
                        .get("ExpressionAttributeNames")
                        .and_then(|v| v.as_object());
                    let vals = req["ExpressionAttributeValues"].as_object().expect("vals");
                    let resolve_attr = |tok: &str| -> String {
                        names
                            .and_then(|m| m.get(tok))
                            .and_then(|v| v.as_str())
                            .unwrap_or(tok)
                            .to_owned()
                    };

                    let mut guard = self.items.lock().expect("lock");
                    let existing = guard.get(&pk);
                    let ok = cond.split(" AND ").all(|clause| {
                        let c = clause.trim();
                        if c.starts_with("attribute_not_exists(") {
                            existing.is_none()
                        } else if c.starts_with("attribute_exists(") {
                            existing.is_some()
                        } else if let Some((lhs, rhs)) = c.split_once(" = ") {
                            let attr = resolve_attr(lhs.trim());
                            let exp_val = vals.get(rhs.trim()).expect("val");
                            existing.and_then(|it| it.get(&attr)) == Some(exp_val)
                        } else {
                            false
                        }
                    });
                    if !ok {
                        return Ok(AwsHttpResponse {
                            status: 400,
                            body: br#"{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException","message":"condition failed"}"#.to_vec(),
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
    fn enforces_genesis_fencing_advance_landmark_and_deleted_item_detection() {
        let mock = Arc::new(MockDynamoTransport::new());
        let store = DynamoDbHwmStore::with_client(
            "mtc-hwm",
            None,
            DynamoDbClient::with_transport(mock.clone()),
        )
        .expect("store");
        let origin = "oid/1.3.6.1.4.1.55555.1001.0.1";

        // 1. Empty -> read returns None; acquire_fence creates genesis via UpdateItem
        assert!(store.read(origin, 1).expect("read").is_none());
        let w1 = store.acquire_fence(origin, 1).expect("fence1");
        assert_eq!(w1.fencing_token, 1);
        assert_eq!(w1.version, 1);
        assert_eq!(w1.size, 0);

        // 2. Advance checkpoint and landmark under writer 1
        let root1 = [0x11u8; 32];
        let w1 = store.advance(&w1, 10, root1).expect("advance 10");
        assert_eq!(w1.size, 10);
        assert_eq!(w1.root, root1);
        assert_eq!(w1.version, 2);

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

        // 4. Writer 2 acquires higher fence -> writer 1 is permanently fenced out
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

        // 6. Deleted DynamoDB item is detected as InvalidState rollback vector (never silently recreated!)
        mock.delete_pk(&DynamoDbHwmStore::partition_key_value(origin, 1));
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

        // Restart cleanly when DynamoDB item matches local size=1:
        let log2 = IssuanceLog::open_with_identity_and_hwm(
            &log_dir,
            &signer,
            id.clone(),
            Some(store.clone()),
        )
        .expect("reopen matching");
        assert_eq!(log2.size(), 1);
        drop(log2);

        // Delete DynamoDB item -> restart MUST refuse (deleted-item rollback vector):
        mock.delete_pk(&DynamoDbHwmStore::partition_key_value(id.log_origin(), 1));
        assert!(
            IssuanceLog::open_with_identity_and_hwm(&log_dir, &signer, id, Some(store)).is_err()
        );
    }
}
