// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use serde::{de, Deserialize, Deserializer};

/// Deserialize a present optional settings object without accepting Serde's
/// positional-array representation of structs.
pub(crate) fn deserialize_optional_object<'de, D, T>(
    deserializer: D,
) -> Result<OptionalField<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
        type Value = OptionalField<T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a settings object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map)).map(OptionalField::present)
        }
    }

    deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
}

/// A marker that deserializes only from the JSON value `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct True;

#[cfg(feature = "schema-gen")]
impl schemars::JsonSchema for True {
    fn schema_name() -> String {
        "True".to_string()
    }

    fn json_schema(_generator: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        use schemars::schema::{InstanceType, Schema, SchemaObject, SingleOrVec};

        Schema::Object(SchemaObject {
            instance_type: Some(SingleOrVec::Single(Box::new(InstanceType::Boolean))),
            enum_values: Some(vec![serde_json::Value::Bool(true)]),
            ..Default::default()
        })
    }
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if bool::deserialize(deserializer)? {
            Ok(Self)
        } else {
            Err(de::Error::custom("expected true"))
        }
    }
}

/// An optional JSON field that distinguishes omission from explicit `null`.
///
/// A missing field becomes an empty `OptionalField` through Serde's `default`
/// handling. A present field must deserialize as `T`; explicit `null` is
/// therefore rejected unless `T` itself accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalField<T>(Option<T>);

#[cfg(feature = "schema-gen")]
impl<T> schemars::JsonSchema for OptionalField<T>
where
    T: schemars::JsonSchema,
{
    fn schema_name() -> String {
        T::schema_name()
    }

    fn json_schema(generator: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        generator.subschema_for::<T>()
    }

    fn is_referenceable() -> bool {
        false
    }
}

impl<T> Default for OptionalField<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> OptionalField<T> {
    /// Construct a field that is present with `value`.
    pub fn present(value: T) -> Self {
        Self(Some(value))
    }

    /// Returns a shared reference to the value when the field was present.
    pub fn as_ref(&self) -> Option<&T> {
        self.0.as_ref()
    }

    /// Converts the field into its optional value.
    pub fn into_option(self) -> Option<T> {
        self.0
    }
}

impl<'de, T> Deserialize<'de> for OptionalField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

/// A non-empty string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptyString(String);

#[cfg(feature = "schema-gen")]
impl schemars::JsonSchema for NonEmptyString {
    fn schema_name() -> String {
        "NonEmptyString".to_string()
    }

    fn json_schema(_generator: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        use schemars::schema::{InstanceType, Schema, SchemaObject, SingleOrVec, StringValidation};

        Schema::Object(SchemaObject {
            instance_type: Some(SingleOrVec::Single(Box::new(InstanceType::String))),
            string: Some(Box::new(StringValidation {
                min_length: Some(1),
                ..Default::default()
            })),
            ..Default::default()
        })
    }
}

impl NonEmptyString {
    /// Creates a validated string.
    ///
    /// Returns an error when `value` is empty.
    pub fn new(value: String) -> Result<Self, String> {
        if value.is_empty() {
            Err("string must not be empty".to_string())
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the validated string as a borrowed string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the validated string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<'de> Deserialize<'de> for NonEmptyString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// An image reference with an explicit registry. The runtime validates its
/// complete syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference(String);

impl ImageReference {
    /// Validate image input before any backend state is opened.
    pub fn new(value: String) -> Result<Self, String> {
        Self::validate(&value)?;
        Ok(Self(value))
    }

    /// Require a registry and repository without validating the complete reference.
    pub fn validate(value: &str) -> Result<(), String> {
        if value.is_empty()
            || value
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\u{feff}')
        {
            return Err("microvm.image must be a nonempty image reference without whitespace or control characters".to_owned());
        }
        let valid_registry = |registry: &str| {
            registry == "localhost"
                || registry
                    .char_indices()
                    .any(|(index, c)| c == '.' && index > 0 && index + 1 < registry.len())
                || registry.rsplit_once(':').is_some_and(|(host, port)| {
                    !host.is_empty()
                        && !port.is_empty()
                        && port.bytes().all(|byte| byte.is_ascii_digit())
                })
        };
        if !value.split_once('/').is_some_and(|(registry, repository)| {
            valid_registry(registry)
                && repository
                    .chars()
                    .next()
                    .is_some_and(|c| !matches!(c, '/' | ':' | '@'))
        }) {
            return Err("microvm.image must include a registry host and image repository, such as docker.io/library/python:3.12-alpine".to_owned());
        }
        Ok(())
    }

    /// Consume the validated input.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<'de> Deserialize<'de> for ImageReference {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema-gen")]
impl schemars::JsonSchema for ImageReference {
    fn schema_name() -> String {
        "ImageReference".to_owned()
    }

    fn json_schema(generator: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut schema = <String as schemars::JsonSchema>::json_schema(generator).into_object();
        let string = schema.string.get_or_insert_with(Default::default);
        string.min_length = Some(1);
        string.pattern = Some(
            r"^(?:localhost|[^\s\x00-\x1f\x7f-\x9f/][^\s\x00-\x1f\x7f-\x9f/.]*\.[^\s\x00-\x1f\x7f-\x9f/]+|[^\s\x00-\x1f\x7f-\x9f/]+:[0-9]+)/[^/:\u0040\s\x00-\x1f\x7f-\x9f][^\s\x00-\x1f\x7f-\x9f]*(?![\s\S])".to_owned(),
        );
        schema.into()
    }
}

/// An IPv4 or IPv6 address literal, without a zone ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpLiteral(std::net::IpAddr);

impl IpLiteral {
    /// Returns the parsed address.
    pub fn into_inner(self) -> std::net::IpAddr {
        self.0
    }
}

impl<'de> Deserialize<'de> for IpLiteral {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value
            .parse()
            .map(Self)
            .map_err(|_| de::Error::custom(format!("'{value}' is not an IP address literal")))
    }
}

#[cfg(feature = "schema-gen")]
impl schemars::JsonSchema for IpLiteral {
    fn schema_name() -> String {
        "IpLiteral".to_owned()
    }

    fn json_schema(generator: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut schema = <String as schemars::JsonSchema>::json_schema(generator).into_object();
        let string = schema.string.get_or_insert_with(Default::default);
        string.max_length = Some(45);
        // Deserialization also rejects the malformed literals this allows.
        string.pattern = Some(
            r"^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)$"
                .to_owned(),
        );
        schema.into()
    }
}

/// A JSON array that must contain at least one element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmptyVec<T>(Vec<T>);

#[cfg(feature = "schema-gen")]
impl<T> schemars::JsonSchema for NonEmptyVec<T>
where
    T: schemars::JsonSchema,
{
    fn schema_name() -> String {
        format!("NonEmptyArray_of_{}", T::schema_name())
    }

    fn json_schema(generator: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        use schemars::schema::{ArrayValidation, InstanceType, Schema, SchemaObject, SingleOrVec};

        Schema::Object(SchemaObject {
            instance_type: Some(SingleOrVec::Single(Box::new(InstanceType::Array))),
            array: Some(Box::new(ArrayValidation {
                items: Some(SingleOrVec::Single(Box::new(
                    generator.subschema_for::<T>(),
                ))),
                min_items: Some(1),
                ..Default::default()
            })),
            ..Default::default()
        })
    }

    fn is_referenceable() -> bool {
        false
    }
}

impl<T> NonEmptyVec<T> {
    /// Creates a validated array.
    ///
    /// Returns an error when `value` is empty.
    pub fn new(value: Vec<T>) -> Result<Self, String> {
        if value.is_empty() {
            Err("array must not be empty".to_string())
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the validated elements as a slice.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// Consumes the wrapper and returns the validated elements.
    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<'de, T> Deserialize<'de> for NonEmptyVec<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Vec::<T>::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_empty_string_accepts_valid() {
        let value = NonEmptyString::new("abc".to_string()).unwrap();
        assert_eq!(value.as_str(), "abc");
    }

    #[test]
    fn non_empty_string_rejects_empty() {
        let error = NonEmptyString::new(String::new()).unwrap_err();
        assert_eq!(error, "string must not be empty");
    }

    #[test]
    fn optional_field_constructs_present_value() {
        let field = OptionalField::present("value".to_string());

        assert_eq!(field.into_option().as_deref(), Some("value"));
    }

    #[test]
    fn optional_field_default_is_absent() {
        let field: OptionalField<String> = OptionalField::default();

        assert_eq!(field.into_option(), None);
    }

    #[cfg(feature = "schema-gen")]
    #[test]
    fn constrained_primitive_schemas_match_deserialization() {
        use schemars::JsonSchema;

        let mut generator = schemars::gen::SchemaGenerator::default();
        let true_schema = serde_json::to_value(True::json_schema(&mut generator)).unwrap();
        assert_eq!(true_schema["type"], "boolean");
        assert_eq!(true_schema["enum"], serde_json::json!([true]));

        let non_empty = serde_json::to_value(NonEmptyString::json_schema(&mut generator)).unwrap();
        assert_eq!(non_empty["type"], "string");
        assert_eq!(non_empty["minLength"], 1);
    }

    #[cfg(feature = "schema-gen")]
    #[test]
    fn optional_field_schema_is_transparent_and_not_referenceable() {
        use schemars::JsonSchema;

        let mut generator = schemars::gen::SchemaGenerator::default();
        let schema =
            serde_json::to_value(OptionalField::<String>::json_schema(&mut generator)).unwrap();

        assert_eq!(schema["type"], "string");
        assert!(schema.get("anyOf").is_none());
        assert!(!OptionalField::<String>::is_referenceable());
    }
}
