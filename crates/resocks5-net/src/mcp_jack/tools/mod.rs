use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde_json::{json, Value};

mod lifecycle;
mod upstreams;

pub use lifecycle::{lifecycle_tools, Deferred, Lifecycle};
pub use upstreams::{upstream_tools, UpstreamSource};

/// Who is calling, taken from the verified `Jack-Auth` signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Caller {
    /// Key id of the caller.
    pub kid: String,
    /// Registry name of the caller.
    pub name: String,
    /// Whether the key has the admin flag.
    pub admin: bool,
}

impl Caller {
    /// A caller, for tests and for hosts that run a tool themselves.
    #[must_use]
    pub fn new(kid: impl Into<String>, name: impl Into<String>, admin: bool) -> Self {
        Self {
            kid: kid.into(),
            name: name.into(),
            admin,
        }
    }
}

/// Why a tool call failed. The message goes back to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToolError {
    /// An argument is missing, mistyped or out of range.
    InvalidArguments(String),
    /// The operation could not be carried out.
    Failed(String),
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments(why) => write!(f, "invalid arguments: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ToolError {}

type Handler = dyn Fn(&Caller, &Value) -> Result<Value, ToolError> + Send + Sync;

/// One management operation.
///
/// A tool is admin-only unless [`Tool::read_only`] says otherwise, so a
/// forgotten setting never opens an operation to every key.
#[derive(Clone)]
pub struct Tool {
    name: String,
    description: String,
    input_schema: Value,
    admin: bool,
    handler: Arc<Handler>,
}

impl fmt::Debug for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tool")
            .field("name", &self.name)
            .field("admin", &self.admin)
            .finish_non_exhaustive()
    }
}

impl Tool {
    /// An admin-only tool without arguments. The handler runs on a blocking
    /// thread, so it may read and write files.
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        handler: impl Fn(&Caller, &Value) -> Result<Value, ToolError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            input_schema: object_schema(&[]),
            admin: true,
            handler: Arc::new(handler),
        }
    }

    /// Lets every registered key call the tool, not only administrators.
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.admin = false;
        self
    }

    /// Sets the JSON Schema of the arguments, usually from [`object_schema`].
    #[must_use]
    pub fn input(mut self, schema: Value) -> Self {
        self.input_schema = schema;
        self
    }

    /// Tool name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether only administrators may call it.
    #[must_use]
    pub fn is_admin_only(&self) -> bool {
        self.admin
    }
}

/// An argument of [`object_schema`]: name, JSON type, description, required.
pub type Arg = (&'static str, &'static str, &'static str, bool);

/// JSON Schema of an object with the given members and no others.
#[must_use]
pub fn object_schema(args: &[Arg]) -> Value {
    let properties: serde_json::Map<String, Value> = args
        .iter()
        .map(|(name, kind, description, _)| {
            (
                (*name).to_owned(),
                json!({ "type": kind, "description": description }),
            )
        })
        .collect();
    let required: Vec<&str> = args
        .iter()
        .filter(|(_, _, _, required)| *required)
        .map(|(name, ..)| *name)
        .collect();
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

/// A named set of tools. A later tool replaces an earlier one with its name.
#[derive(Debug, Clone, Default)]
pub struct ToolSet {
    tools: BTreeMap<String, Tool>,
}

impl ToolSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one tool.
    #[must_use]
    pub fn with(mut self, tool: Tool) -> Self {
        self.tools.insert(tool.name.clone(), tool);
        self
    }

    /// Adds every tool of `other`.
    #[must_use]
    pub fn merge(mut self, other: ToolSet) -> Self {
        self.tools.extend(other.tools);
        self
    }

    /// Names in the listing order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.tools.keys().map(String::as_str)
    }

    pub(super) fn get(&self, name: &str) -> Option<&Tool> {
        self.tools.get(name)
    }

    /// The `tools` member of a `tools/list` answer for this caller.
    pub(super) fn listing(&self, caller: &Caller) -> Vec<Value> {
        self.tools
            .values()
            .filter(|tool| caller.admin || !tool.admin)
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                })
            })
            .collect()
    }

    /// Runs one tool for `caller`, checking the admin flag first.
    ///
    /// Returns `None` for a name outside the set.
    pub fn call(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
    ) -> Option<Result<Value, ToolError>> {
        let tool = self.tools.get(name)?;
        if tool.admin && !caller.admin {
            return Some(Err(ToolError::Failed(
                "this tool needs an administrator key".to_owned(),
            )));
        }
        Some((tool.handler)(caller, arguments))
    }
}

/// A required string member of the arguments.
pub fn required_str<'a>(arguments: &'a Value, name: &str) -> Result<&'a str, ToolError> {
    optional_str(arguments, name)?
        .ok_or_else(|| ToolError::InvalidArguments(format!("`{name}` is required")))
}

/// An optional string member; a member of another type is an error.
pub fn optional_str<'a>(arguments: &'a Value, name: &str) -> Result<Option<&'a str>, ToolError> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(ToolError::InvalidArguments(format!(
            "`{name}` must be a string"
        ))),
    }
}

/// An optional boolean member; a member of another type is an error.
pub fn optional_bool(arguments: &Value, name: &str) -> Result<Option<bool>, ToolError> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(ToolError::InvalidArguments(format!(
            "`{name}` must be true or false"
        ))),
    }
}

/// An optional non-negative integer member.
pub fn optional_u64(arguments: &Value, name: &str) -> Result<Option<u64>, ToolError> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            ToolError::InvalidArguments(format!("`{name}` must be a non-negative integer"))
        }),
    }
}
