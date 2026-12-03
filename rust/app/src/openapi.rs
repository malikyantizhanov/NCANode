//! Embedded `home.html`, ASCII banner (`NCANode.banner()`), and OpenAPI 3.1 YAML/JSON rendering.

use serde_json::{Map, Value, json};

pub const EMBEDDED_HOME_HTML: &str = include_str!("../../../src/main/resources/home.html");
pub const EMBEDDED_OPENAPI_YAML: &str = include_str!("../../../openapi.yml");

/// Exact ASCII banner from `NCANode.java`.
pub fn banner() -> &'static str {
    concat!(
        " ____  _____   ______       _       ____  _____               __          ______   \n",
        "|_   \\|_   _|.' ___  |     / \\     |_   \\|_   _|             |  ]        / ____ `. \n",
        "  |   \\ | | / .'   \\_|    / _ \\      |   \\ | |   .--.    .--.| | .---.   `'  __) | \n",
        "  | |\\ \\| | | |          / ___ \\     | |\\ \\| | / .'`\\ \\/ /'`\\' |/ /__\\\\  _  |__ '. \n",
        " _| |_\\   |_\\ `.___.'\\ _/ /   \\ \\_  _| |_\\   |_| \\__. || \\__/  || \\__., | \\____) | \n",
        "|_____|\\____|`.____ .'|____| |____||_____|\\____|'.__.'  '.__.;__]'.__.'  \\______.' \n",
    )
}

/// Renders `home.html` with `#{VERSION}` and `#{BANNER}` substituted, matching `HomePageController.java`.
pub fn render_home_html(version: &str) -> String {
    EMBEDDED_HOME_HTML
        .replace("#{VERSION}", version)
        .replace("#{BANNER}", banner())
}

/// Renders `openapi.yml`, substituting `SWAGGER_RELATIVE_PATH` into `servers[0].url` if configured.
pub fn render_openapi_yaml(swagger_relative_path: &str) -> String {
    if swagger_relative_path.is_empty() {
        EMBEDDED_OPENAPI_YAML.to_string()
    } else {
        let escaped = swagger_relative_path
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        EMBEDDED_OPENAPI_YAML.replacen("  url: \"\"\n", &format!("  url: \"{escaped}\"\n"), 1)
    }
}

/// Converts the embedded `openapi.yml` into an OpenAPI 3.1 JSON document (`GET /v3/api-docs`).
pub fn render_openapi_json(swagger_relative_path: &str) -> Value {
    let mut doc = parse_jackson_yaml(EMBEDDED_OPENAPI_YAML)
        .unwrap_or_else(|_| json!({ "openapi": "3.1.0", "paths": {} }));
    if let Some(servers) = doc.get_mut("servers").and_then(Value::as_array_mut)
        && let Some(first) = servers.first_mut().and_then(Value::as_object_mut)
    {
        first.insert(
            "url".into(),
            Value::String(swagger_relative_path.to_string()),
        );
    }
    doc
}

/// Renders Springdoc's `/v3/api-docs/swagger-config` JSON (`application.yml` lines 68-70).
pub fn swagger_config_json(swagger_relative_path: &str) -> Value {
    let prefix = swagger_relative_path.trim_end_matches('/');
    json!({
        "configUrl": format!("{prefix}/v3/api-docs/swagger-config"),
        "oauth2RedirectUrl": format!("{prefix}/swagger-ui/oauth2-redirect.html"),
        "url": format!("{prefix}/v3/api-docs"),
        "validatorUrl": ""
    })
}

/// Lightweight parser for Jackson `YAMLMapper`-generated YAML (`openapi.yml`).
pub fn parse_jackson_yaml(yaml: &str) -> Result<Value, String> {
    let lines: Vec<(usize, &str)> = yaml
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_end_matches('\r');
            if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
                None
            } else {
                let indent = trimmed.len() - trimmed.trim_start_matches(' ').len();
                Some((indent, &trimmed[indent..]))
            }
        })
        .collect();

    let mut idx = 0;
    parse_node(&lines, &mut idx, 0)
}

fn parse_node(
    lines: &[(usize, &str)],
    idx: &mut usize,
    min_indent: usize,
) -> Result<Value, String> {
    if *idx >= lines.len() {
        return Ok(Value::Null);
    }
    let (indent, content) = lines[*idx];
    if indent < min_indent {
        return Ok(Value::Null);
    }
    if content.starts_with("- ") || content == "-" {
        parse_sequence(lines, idx, indent)
    } else {
        parse_mapping(lines, idx, indent)
    }
}

fn parse_sequence(
    lines: &[(usize, &str)],
    idx: &mut usize,
    seq_indent: usize,
) -> Result<Value, String> {
    let mut items = Vec::new();
    while *idx < lines.len() {
        let (indent, content) = lines[*idx];
        if indent != seq_indent || !(content.starts_with("- ") || content == "-") {
            break;
        }
        let rest = if content == "-" {
            ""
        } else {
            content[2..].trim()
        };

        if rest.is_empty() {
            *idx += 1;
            items.push(parse_node(lines, idx, seq_indent + 1)?);
        } else if let Some((k, v)) = split_yaml_key_val(rest) {
            // Inline mapping item: `- description: "current server"` followed by `  url: ""`
            let mut map = Map::new();
            *idx += 1;
            if v.is_empty() {
                let val = parse_child_value(lines, idx, seq_indent + 2)?;
                map.insert(unquote_yaml_str(k), val);
            } else {
                map.insert(unquote_yaml_str(k), parse_yaml_scalar(v)?);
            }
            let prop_indent = seq_indent + 2;
            while *idx < lines.len() {
                let (next_indent, next_content) = lines[*idx];
                if next_indent < prop_indent
                    || (next_indent == seq_indent && next_content.starts_with('-'))
                {
                    break;
                }
                if next_indent != prop_indent {
                    break;
                }
                let (pk, pv) = split_yaml_key_val(next_content)
                    .ok_or_else(|| format!("expected mapping entry, got: {next_content}"))?;
                *idx += 1;
                if pv.is_empty() {
                    let val = parse_child_value(lines, idx, prop_indent)?;
                    map.insert(unquote_yaml_str(pk), val);
                } else {
                    map.insert(unquote_yaml_str(pk), parse_yaml_scalar(pv)?);
                }
            }
            items.push(Value::Object(map));
        } else {
            *idx += 1;
            items.push(parse_yaml_scalar(rest)?);
        }
    }
    Ok(Value::Array(items))
}

fn parse_mapping(
    lines: &[(usize, &str)],
    idx: &mut usize,
    map_indent: usize,
) -> Result<Value, String> {
    let mut map = Map::new();
    while *idx < lines.len() {
        let (indent, content) = lines[*idx];
        if indent != map_indent || content.starts_with("- ") || content == "-" {
            break;
        }
        let (k, v) = split_yaml_key_val(content)
            .ok_or_else(|| format!("expected key: value at indent {indent}, got: {content}"))?;
        *idx += 1;
        if v.is_empty() {
            let child = parse_child_value(lines, idx, map_indent)?;
            map.insert(unquote_yaml_str(k), child);
        } else {
            map.insert(unquote_yaml_str(k), parse_yaml_scalar(v)?);
        }
    }
    Ok(Value::Object(map))
}

fn parse_child_value(
    lines: &[(usize, &str)],
    idx: &mut usize,
    parent_indent: usize,
) -> Result<Value, String> {
    if *idx >= lines.len() {
        return Ok(Value::Null);
    }
    let (next_indent, next_content) = lines[*idx];
    // Blockless sequence under key (`enum:\n- "A"` where `-` has `next_indent == parent_indent`)
    if next_indent == parent_indent && (next_content.starts_with("- ") || next_content == "-") {
        return parse_sequence(lines, idx, parent_indent);
    }
    if next_indent > parent_indent {
        return parse_node(lines, idx, next_indent);
    }
    Ok(Value::Null)
}

fn split_yaml_key_val(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' && quote == b'"' {
                i += 2;
                continue;
            }
            if bytes[i] == quote {
                let after = &s[i + 1..];
                if let Some(rest) = after.strip_prefix(':') {
                    return Some((&s[..=i], rest.trim()));
                }
                return None;
            }
            i += 1;
        }
        return None;
    }
    let colon = s.find(':')?;
    let key = s[..colon].trim();
    let after = &s[colon + 1..];
    if !after.is_empty() && !after.starts_with(' ') {
        // e.g. unquoted URL `http://...` is a scalar, not a mapping key
        return None;
    }
    Some((key, after.trim()))
}

fn unquote_yaml_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        serde_json::from_str::<String>(trimmed)
            .unwrap_or_else(|_| trimmed[1..trimmed.len() - 1].to_string())
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else {
        trimmed.to_string()
    }
}

fn parse_yaml_scalar(raw: &str) -> Result<Value, String> {
    let s = raw.trim();
    if s.starts_with('"') || s.starts_with('\'') {
        return Ok(Value::String(unquote_yaml_str(s)));
    }
    match s {
        "true" => return Ok(Value::Bool(true)),
        "false" => return Ok(Value::Bool(false)),
        "null" | "~" => return Ok(Value::Null),
        "[]" => return Ok(Value::Array(Vec::new())),
        "{}" => return Ok(Value::Object(Map::new())),
        _ => {}
    }
    if let Ok(n) = s.parse::<i64>() {
        return Ok(Value::Number(n.into()));
    }
    if let Ok(f) = s.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return Ok(Value::Number(num));
    }
    Ok(Value::String(s.to_string()))
}
