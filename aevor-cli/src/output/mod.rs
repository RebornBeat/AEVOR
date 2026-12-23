//! Output formatting.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum OutputFormat { #[default] Human, Json, Table }

impl std::str::FromStr for OutputFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s { "json" => Ok(Self::Json), "table" => Ok(Self::Table), _ => Ok(Self::Human) }
    }
}

pub struct TableFormatter;
pub struct JsonFormatter;
pub struct HumanFormatter;

pub struct OutputWriter { format: OutputFormat, quiet: bool }
impl OutputWriter {
    pub fn new(format: OutputFormat, quiet: bool) -> Self { Self { format, quiet } }
    pub fn print<T: Serialize>(&self, data: &T) {
        if self.quiet { return; }
        match self.format {
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(data).unwrap_or_default()),
            _ => print!("{}", human(&serde_json::to_value(data).unwrap_or_default(), 0)),
        }
    }
}

/// `key: value` lines, nested values indented.
fn human(value: &serde_json::Value, indent: usize) -> String {
    use serde_json::Value;
    let pad = " ".repeat(indent);
    let scalar = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => Some("-".to_string()),
        Value::Bool(b) => Some(if *b { "yes" } else { "no" }.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(a) if a.is_empty() => Some("none".to_string()),
        Value::Array(_) | Value::Object(_) => None,
    };
    if let Some(text) = scalar(value) {
        return format!("{pad}{text}\n");
    }
    let entry = |label: String, v: &Value| match scalar(v) {
        Some(text) => format!("{pad}{label} {text}\n"),
        None => format!("{pad}{label}\n{}", human(v, indent + 2)),
    };
    match value {
        Value::Object(map) => map.iter().map(|(k, v)| entry(format!("{k}:"), v)).collect(),
        Value::Array(items) => items.iter().map(|v| entry("-".to_string(), v)).collect(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_output_is_plain_lines() {
        let value = serde_json::json!({"a": 1, "b": null, "c": [{"d": "x"}], "e": []});
        assert_eq!(human(&value, 0), "a: 1\nb: -\nc:\n  -\n    d: x\ne: none\n");
    }

    #[test]
    fn output_format_from_str() {
        use std::str::FromStr;
        assert_eq!(OutputFormat::from_str("json").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::from_str("table").unwrap(), OutputFormat::Table);
        assert_eq!(OutputFormat::from_str("anything").unwrap(), OutputFormat::Human);
    }

    #[test]
    fn output_format_default_is_human() {
        assert_eq!(OutputFormat::default(), OutputFormat::Human);
    }

    #[test]
    fn output_writer_quiet_suppresses_output() {
        let w = OutputWriter::new(OutputFormat::Json, true);
        // quiet=true: print is a no-op — just verify construction
        assert!(w.quiet);
    }

    #[test]
    fn output_writer_not_quiet() {
        let w = OutputWriter::new(OutputFormat::Human, false);
        assert!(!w.quiet);
    }
}
