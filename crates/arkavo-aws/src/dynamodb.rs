//! Minimal Amazon DynamoDB client (`GetItem` with `ConsistentRead = true` and
//! conditional `UpdateItem` with `ReturnValuesOnConditionCheckFailure = "ALL_OLD"`).
//!
//! Intentionally omits `PutItem`, `DeleteItem`, and `BatchWriteItem` so the CA's
//! IAM policy can explicitly deny destructive/overwriting operations while
//! performing atomic genesis creation (`attribute_not_exists(#pk)`) and fenced
//! CAS updates strictly via conditional `UpdateItem`.
//!
//! Never replays `UpdateItem` on ambiguous transport/5xx errors; surfaces
//! [`AwsError::Ambiguous`] so callers can inspect or recover cleanly.
//!
//! Supports explicit `endpoint_url` because DynamoDB Interface VPC Endpoints
//! (AWS PrivateLink) do not support Private DNS.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::AwsError;
use crate::creds::CredentialProvider;
use crate::http::{
    AwsJsonTransport, DEFAULT_AWS_TIMEOUT, HttpsAwsTransport, post_dynamodb_update_with_retries,
    post_json_with_retries,
};

const DYNAMO_SERVICE: &str = "dynamodb";
const DYNAMO_CONTENT_TYPE: &str = "application/x-amz-json-1.0";
const DYNAMO_TARGET_GET_ITEM: &str = "DynamoDB_20120810.GetItem";
const DYNAMO_TARGET_UPDATE_ITEM: &str = "DynamoDB_20120810.UpdateItem";

/// Attribute value map (`{"attr": {"S": "..."} | {"N": "..."}}`).
pub type DynamoItem = Map<String, Value>;

/// Conditional `UpdateItem` request.
#[derive(Clone, Debug, Serialize)]
pub struct DynamoUpdateRequest {
    /// Target DynamoDB table name.
    #[serde(rename = "TableName")]
    pub table_name: String,
    /// Primary key map (`{pk_attr: {"S": pk_val}}`).
    #[serde(rename = "Key")]
    pub key: DynamoItem,
    /// `SET ...` update expression.
    #[serde(rename = "UpdateExpression")]
    pub update_expression: String,
    /// Atomic compare-and-set condition expression.
    #[serde(rename = "ConditionExpression")]
    pub condition_expression: String,
    /// Expression attribute names (`#sz` -> `"size"`, etc.).
    #[serde(
        rename = "ExpressionAttributeNames",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub expression_attribute_names: BTreeMap<String, String>,
    /// Expression attribute values (`:v` -> `{"N": "1"}`).
    #[serde(
        rename = "ExpressionAttributeValues",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub expression_attribute_values: BTreeMap<String, Value>,
    /// Always `"ALL_NEW"` so callers inspect the exact stored item atomically.
    #[serde(rename = "ReturnValues")]
    pub return_values: &'static str,
    /// Optional `"ALL_OLD"` so `ConditionalCheckFailedException` carries the exact
    /// atomic conflicting item snapshot without a racy follow-up `GetItem`.
    #[serde(
        rename = "ReturnValuesOnConditionCheckFailure",
        skip_serializing_if = "Option::is_none"
    )]
    pub return_values_on_condition_check_failure: Option<&'static str>,
}

/// Outcome of [`DynamoDbClient::update_item`].
#[derive(Clone, Debug)]
pub enum DynamoUpdateOutcome {
    /// Condition matched and item was atomically created/updated.
    Updated(DynamoItem),
    /// `ConditionalCheckFailedException`: precondition was not met; contains
    /// the atomic `ALL_OLD` item snapshot when present on the server (`None` if
    /// the item did not exist in DynamoDB).
    ConditionalCheckFailed(Option<DynamoItem>),
}

/// Minimal strongly-consistent DynamoDB client.
pub struct DynamoDbClient {
    transport: Arc<dyn AwsJsonTransport>,
}

impl DynamoDbClient {
    /// Creates an HTTPS DynamoDB client pinned to Amazon Trust Services roots
    /// (or an explicit `ca_bundle`).
    ///
    /// Pass `endpoint_url = Some("https://vpce-...dynamodb.<region>.vpce.amazonaws.com")`
    /// when routing through an AWS PrivateLink Interface VPC Endpoint.
    ///
    /// # Errors
    ///
    /// Fails closed if `region` or `endpoint_url` is invalid or TLS init fails.
    pub fn new(
        region: &str,
        endpoint_url: Option<&str>,
        ca_bundle: Option<&Path>,
        timeout: Option<Duration>,
        creds: Arc<dyn CredentialProvider>,
    ) -> Result<Self, AwsError> {
        let default_url = format!("https://dynamodb.{region}.amazonaws.com");
        let url = endpoint_url.unwrap_or(&default_url);
        let transport = HttpsAwsTransport::new(
            region,
            url,
            ca_bundle,
            timeout.unwrap_or(DEFAULT_AWS_TIMEOUT),
            creds,
        )?;
        Ok(Self {
            transport: Arc::new(transport),
        })
    }

    /// Creates a client backed by a custom [`AwsJsonTransport`] (for tests).
    #[must_use]
    pub fn with_transport(transport: Arc<dyn AwsJsonTransport>) -> Self {
        Self { transport }
    }

    /// Performs a strongly consistent `GetItem` (`ConsistentRead: true`).
    ///
    /// # Errors
    ///
    /// Fails closed on network, permission, or protocol errors.
    pub fn get_item(
        &self,
        table_name: &str,
        pk_attr: &str,
        pk_value: &str,
    ) -> Result<Option<DynamoItem>, AwsError> {
        #[derive(Serialize)]
        struct Req<'a> {
            #[serde(rename = "TableName")]
            table_name: &'a str,
            #[serde(rename = "Key")]
            key: DynamoItem,
            #[serde(rename = "ConsistentRead")]
            consistent_read: bool,
        }
        #[derive(Deserialize)]
        struct Resp {
            #[serde(rename = "Item")]
            item: Option<DynamoItem>,
        }

        let mut key = DynamoItem::new();
        key.insert(pk_attr.to_owned(), dynamo_str(pk_value));
        let payload = serde_json::to_vec(&Req {
            table_name,
            key,
            consistent_read: true,
        })
        .map_err(|err| AwsError::Protocol(err.to_string()))?;

        let raw = post_json_with_retries(
            self.transport.as_ref(),
            DYNAMO_SERVICE,
            DYNAMO_TARGET_GET_ITEM,
            DYNAMO_CONTENT_TYPE,
            &payload,
            true,
        )?;
        let resp: Resp = serde_json::from_slice(&raw)
            .map_err(|_| AwsError::Protocol("malformed DynamoDB GetItem response".to_owned()))?;
        Ok(resp.item)
    }

    /// Performs a conditional `UpdateItem` returning [`DynamoUpdateOutcome::ConditionalCheckFailed`]
    /// (with the atomic `ALL_OLD` item snapshot when returned by DynamoDB) when the
    /// CAS precondition fails.
    ///
    /// Never replays on ambiguous transport or 5xx errors; returns [`AwsError::Ambiguous`].
    ///
    /// # Errors
    ///
    /// Fails closed on ambiguous commit, permission, throttling (after retries), or protocol errors.
    pub fn update_item(&self, req: &DynamoUpdateRequest) -> Result<DynamoUpdateOutcome, AwsError> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(rename = "Attributes")]
            attributes: Option<DynamoItem>,
        }
        #[derive(Deserialize)]
        struct CondErrBody {
            #[serde(rename = "Item")]
            item: Option<DynamoItem>,
        }

        let payload = serde_json::to_vec(req).map_err(|err| AwsError::Protocol(err.to_string()))?;

        match post_dynamodb_update_with_retries(
            self.transport.as_ref(),
            DYNAMO_TARGET_UPDATE_ITEM,
            DYNAMO_CONTENT_TYPE,
            &payload,
        )? {
            Ok(raw) => {
                let resp: Resp = serde_json::from_slice(&raw).map_err(|_| {
                    AwsError::Protocol("malformed DynamoDB UpdateItem response".to_owned())
                })?;
                let attrs = resp.attributes.ok_or_else(|| {
                    AwsError::Protocol("DynamoDB UpdateItem missing Attributes".to_owned())
                })?;
                Ok(DynamoUpdateOutcome::Updated(attrs))
            }
            Err(err_body) => {
                let old_item = serde_json::from_slice::<CondErrBody>(&err_body)
                    .ok()
                    .and_then(|parsed| parsed.item);
                Ok(DynamoUpdateOutcome::ConditionalCheckFailed(old_item))
            }
        }
    }
}

/// Helper: constructs a DynamoDB String attribute (`{"S": value}`).
#[must_use]
pub fn dynamo_str(value: &str) -> Value {
    let mut m = Map::new();
    m.insert("S".to_owned(), Value::String(value.to_owned()));
    Value::Object(m)
}

/// Helper: constructs a DynamoDB Number attribute (`{"N": value.to_string()}`).
#[must_use]
pub fn dynamo_u64(value: u64) -> Value {
    let mut m = Map::new();
    m.insert("N".to_owned(), Value::String(value.to_string()));
    Value::Object(m)
}

/// Helper: extracts a DynamoDB String attribute.
#[must_use]
pub fn get_dynamo_str<'a>(item: &'a DynamoItem, attr: &str) -> Option<&'a str> {
    item.get(attr)?.as_object()?.get("S")?.as_str()
}

/// Helper: extracts a DynamoDB `u64` Number attribute.
#[must_use]
pub fn get_dynamo_u64(item: &DynamoItem, attr: &str) -> Option<u64> {
    item.get(attr)?
        .as_object()?
        .get("N")?
        .as_str()?
        .parse()
        .ok()
}
