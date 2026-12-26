//! Reads the XML in which Windows hands over live log records.
//!
//! Attackers choose much of the text in a record, script contents above all.
//! A strict parser would reject a whole record over one odd character, and so
//! let them hide it. This one takes what it can get and never fails.

use serde_json::{Map, Value};

/// Deeper nesting than any real record has.
const MAX_DEPTH: usize = 32;

/// Converts a record to the shape that the `.evtx` reader gives: elements as
/// objects, attributes under `<name>_attributes`, and `<Data Name="x">` as `x`.
pub fn parse(xml: &str) -> Value {
    let mut out = Map::new();
    Reader { rest: xml }.children(&mut out, 0);
    Value::Object(out)
}

struct Reader<'a> {
    rest: &'a str,
}

struct Tag<'a> {
    name: &'a str,
    attributes: Map<String, Value>,
    closed: bool,
}

impl<'a> Reader<'a> {
    /// Reads up to the end tag of the current element. Returns its own text.
    fn children(&mut self, out: &mut Map<String, Value>, depth: usize) -> String {
        let mut text = String::new();
        while let Some(at) = self.rest.find('<') {
            unescape(&self.rest[..at], &mut text);
            self.rest = &self.rest[at..];
            if let Some(cdata) = self.rest.strip_prefix("<![CDATA[") {
                let (inside, after) = cdata.split_once("]]>").unwrap_or((cdata, ""));
                text.push_str(inside);
                self.rest = after;
            } else if self.rest.starts_with("</") {
                self.skip_past('>');
                return text;
            } else if self.rest.starts_with("<?") || self.rest.starts_with("<!") {
                self.skip_past('>');
            } else {
                self.element(out, depth);
            }
        }
        unescape(self.rest, &mut text);
        self.rest = "";
        text
    }

    fn element(&mut self, out: &mut Map<String, Value>, depth: usize) {
        let mut tag = self.tag();
        let mut inner = Map::new();
        let text = if tag.closed {
            String::new()
        } else if depth < MAX_DEPTH {
            self.children(&mut inner, depth + 1)
        } else {
            self.rest = "";
            String::new()
        };
        // Empty text stays: rules tell an empty field from a missing one.
        let value = if inner.is_empty() { Value::String(text) } else { Value::Object(inner) };
        let name = match tag.attributes.remove("Name") {
            Some(Value::String(name)) if tag.name == "Data" => name,
            Some(other) => {
                tag.attributes.insert("Name".into(), other);
                tag.name.to_string()
            }
            None => tag.name.to_string(),
        };
        if !tag.attributes.is_empty() {
            out.insert(format!("{name}_attributes"), Value::Object(tag.attributes));
        }
        match out.get_mut(&name) {
            None => {
                out.insert(name, value);
            }
            Some(Value::Array(items)) => items.push(value),
            Some(first) => *first = Value::Array(vec![first.take(), value]),
        }
    }

    /// Reads `<name a="1" b='2'>`, with `rest` at the `<`.
    fn tag(&mut self) -> Tag<'a> {
        let s = &self.rest[1..];
        let end = s.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(s.len());
        let name = s[..end].rsplit(':').next().unwrap_or("");
        self.rest = &s[end..];
        let mut attributes = Map::new();
        loop {
            self.rest = self.rest.trim_start();
            if let Some(after) = self.rest.strip_prefix("/>") {
                self.rest = after;
                return Tag { name, attributes, closed: true };
            }
            if let Some(after) = self.rest.strip_prefix('>') {
                self.rest = after;
                return Tag { name, attributes, closed: false };
            }
            let quoted = self.rest.split_once('=').and_then(|(key, after)| {
                let after = after.trim_start();
                let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
                let (value, after) = after[1..].split_once(quote)?;
                Some((key.trim(), value, after))
            });
            let Some((key, value, after)) = quoted else {
                self.skip_past('>');
                return Tag { name, attributes, closed: false };
            };
            if !key.starts_with("xmlns") {
                let mut text = String::new();
                unescape(value, &mut text);
                attributes.insert(key.to_string(), Value::String(text));
            }
            self.rest = after;
        }
    }

    fn skip_past(&mut self, end: char) {
        self.rest = self.rest.split_once(end).map_or("", |(_, after)| after);
    }
}

/// Appends `raw` with `&lt;` and the like resolved. Unknown ones stay as is.
fn unescape(mut raw: &str, out: &mut String) {
    while let Some(at) = raw.find('&') {
        out.push_str(&raw[..at]);
        raw = &raw[at..];
        // The longest valid one is "&#x10FFFF;".
        let end = raw.bytes().take(12).position(|b| b == b';');
        match end.and_then(|end| Some((entity(&raw[1..end])?, end))) {
            Some((c, end)) => {
                out.push(c);
                raw = &raw[end + 1..];
            }
            None => {
                out.push('&');
                raw = &raw[1..];
            }
        }
    }
    out.push_str(raw);
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        _ => {
            let code = name.strip_prefix('#')?;
            let code = match code.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => code.parse().ok()?,
            };
            char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::parse;
    use serde_json::json;

    #[test]
    fn record_becomes_nested_values() {
        let xml = "<Event xmlns='http://x'><System><Provider Name='P' Guid=\"{1}\"/><EventID Qualifiers=''>7</EventID>\
                   <Channel>System</Channel></System><EventData><Data Name='a'>1 &lt; 2 &amp; &#x41;&#66;</Data>\
                   <Data Name='empty'/><Data>x</Data><Data>y</Data></EventData></Event>";
        assert_eq!(
            parse(xml),
            json!({"Event": {
                "System": {
                    "Provider_attributes": {"Name": "P", "Guid": "{1}"}, "Provider": "",
                    "EventID_attributes": {"Qualifiers": ""}, "EventID": "7", "Channel": "System"
                },
                "EventData": {"a": "1 < 2 & AB", "empty": "", "Data": ["x", "y"]}
            }})
        );
    }

    #[test]
    fn odd_characters_do_not_hide_the_rest() {
        let xml = "<Event><EventData><Data Name='s'>a\u{1b}\0&#x0;&#xD800;&bogus; & b</Data><Data Name='t'>still here</Data>";
        let data = &parse(xml)["Event"]["EventData"];
        assert_eq!(data["s"], "a\u{1b}\0\0\u{fffd}&bogus; & b");
        assert_eq!(data["t"], "still here");
    }

    #[test]
    fn broken_input_never_panics() {
        let good = "<Event a='1'><b c=\"&lt;\">x&amp;é</b><!-- n --><![CDATA[<z>]]><d/></Event>";
        for (i, _) in good.char_indices() {
            parse(&good[..i]);
            parse(&good[i..]);
        }
        parse(&"<a>".repeat(10_000));
        parse("<a b='1' b='2' = '' ></a></a></a><");
        parse("<é ü='ß'>&é;</é>");
    }
}
