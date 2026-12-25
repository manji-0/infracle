//! The boundary of the Terraform commands: the JSON `terraform show -json` writes for a state,
//! read into the typed records the generator takes. Nothing past this file sees JSON.

use infracle_core::terraform::state::{Address, Attr, Attrs, Index, Resource, State};
use serde_json::{Map, Value};

/// The managed resources of a state document, with their modules' resources, in document order.
pub fn read(text: &str) -> Result<State, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let Some(top) = doc.as_object() else {
        return Err("expected the JSON object `terraform show -json` writes".into());
    };
    if top.contains_key("planned_values") || top.contains_key("resource_changes") {
        return Err(
            "this is the JSON of a plan; read the JSON of a state (`terraform show -json` \
             without a plan file)"
                .into(),
        );
    }
    if !top.contains_key("format_version") {
        return Err("not the output of `terraform show -json`: no `format_version`".into());
    }
    let mut state = State::default();
    // A state with no resources has no `values`.
    if let Some(root) = top.get("values").and_then(|v| v.get("root_module")) {
        module(root, &mut state)?;
    }
    Ok(state)
}

/// The data sources the import reads: the organization's structure, which a workload state
/// often reads rather than manages, and the SCPs attached at a target, which prove a level's
/// ceiling whole (docs/guardrail-import.md, What the import writes, Decision 2); the document of
/// a managed policy and the permissions of a role, which win over the import's generated tables
/// (docs/managed-templates.md, Decisions 4 and 8); and a version of a secret made elsewhere, which
/// may hold the login of a database of the state (docs/data-policies.md, Decision 9).
const READ_DATA: &[&str] = &[
    "aws_organizations_organization",
    "aws_organizations_organizational_unit",
    "aws_organizations_policies_for_target",
    "aws_iam_policy",
    "aws_secretsmanager_secret_version",
    "google_iam_role",
    "google_secret_manager_secret_version",
    "google_secret_manager_secret_version_access",
    "google_secret_manager_regional_secret_version",
    "google_secret_manager_regional_secret_version_access",
];

/// The data sources that name or hold a secret without being proof of its content. Each is kept under the
/// type `data.<type>`, which no resource has: the import reads the first two as a secret of the
/// provider, and lists the others as not modeled.
const NAMES_SECRET: &[&str] = &[
    "google_secret_manager_secret",
    "google_secret_manager_regional_secret",
    "google_secret_manager_secrets",
    "google_secret_manager_regional_secrets",
    "google_kms_secret",
    "google_kms_secret_asymmetric",
];

fn module(module: &Value, state: &mut State) -> Result<(), String> {
    for resource in module
        .get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        // A data source is read, not managed: nothing to model, except the ones the import
        // reads as proof of what the provider holds (READ_DATA).
        let tf_type = resource.get("type").and_then(Value::as_str);
        if resource.get("mode").and_then(Value::as_str) != Some("data")
            || tf_type.is_some_and(|t| READ_DATA.contains(&t))
        {
            state.resources.push(parse(resource)?);
        } else if tf_type.is_some_and(|t| NAMES_SECRET.contains(&t)) {
            let mut r = parse(resource)?;
            r.tf_type = format!("data.{}", r.tf_type);
            state.resources.push(r);
        }
    }
    for child in module
        .get("child_modules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        self::module(child, state)?;
    }
    Ok(())
}

fn parse(resource: &Value) -> Result<Resource, String> {
    let text = |key: &str| -> Result<String, String> {
        resource
            .get(key)
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or_else(|| {
                // Never the resource itself: its values may hold a secret.
                let named = ["address", "type", "name"]
                    .iter()
                    .filter_map(|k| Some(format!("{k} `{}`", resource.get(k)?.as_str()?)))
                    .collect::<Vec<_>>();
                let which = match named.is_empty() {
                    true => "it names nothing else".to_string(),
                    false => named.join(", "),
                };
                format!("a resource of the state has no `{key}` ({which})")
            })
    };
    let index = match resource.get("index") {
        None | Some(Value::Null) => None,
        Some(Value::String(key)) => Some(Index::Key(key.clone())),
        Some(Value::Number(n)) => n.as_u64().map(Index::Count),
        Some(_) => {
            return Err("an `index` of a resource is neither a text nor a whole number".into())
        }
    };
    let marks = resource.get("sensitive_values").and_then(Value::as_object);
    Ok(Resource {
        address: Address::new(text("address")?),
        tf_type: text("type")?,
        name: text("name")?,
        index,
        attrs: resource
            .get("values")
            .and_then(Value::as_object)
            .map(|values| attrs(values, marks))
            .unwrap_or_default(),
    })
}

/// `marks`: the `sensitive_values` of a resource. A null marked there is a value that is withheld.
fn attrs(object: &Map<String, Value>, marks: Option<&Map<String, Value>>) -> Attrs {
    let nulls = object.iter().filter(|(_, v)| v.is_null());
    let withheld = |k: &String| marks.and_then(|m| m.get(k)) == Some(&Value::Bool(true));
    let partial = object.iter().filter(|(k, v)| match v {
        Value::Null => withheld(k),
        v => is_partial(v),
    });
    Attrs::new(
        object
            .iter()
            .filter_map(|(k, v)| attr(v, marks.and_then(|m| m.get(k))).map(|a| (k.clone(), a))),
    )
    .with_nulls(nulls.map(|(k, _)| k.clone()))
    .with_partial(partial.map(|(k, _)| k.clone()))
}

/// Whether [`attr`] leaves out a part of the value that no object in it tells of.
fn is_partial(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(|v| v.is_null() || is_partial(v)),
        Value::Number(_) => attr(value, None).is_none(),
        _ => false,
    }
}

/// The kinds of value a mapping reads. A null, or a number that is not an integer, is left out
/// and reads as absent; a number written with a fraction that is zero, such as a
/// `capacity_scaler` of `0.0`, is the integer.
fn attr(value: &Value, marks: Option<&Value>) -> Option<Attr> {
    match value {
        Value::String(s) => Some(Attr::Text(s.clone())),
        Value::Bool(b) => Some(Attr::Flag(*b)),
        Value::Number(n) => n
            .as_i64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.fract() == 0.0 && f.abs() < 1e15)
                    .map(|f| f as i64)
            })
            .map(Attr::Int),
        Value::Array(items) => {
            let mark = |i: usize| marks.and_then(|m| m.get(i));
            let items = items.iter().enumerate();
            let items = items.filter_map(|(i, v)| attr(v, mark(i)));
            Some(Attr::List(items.collect()))
        }
        Value::Object(o) => Some(Attr::Block(attrs(o, marks.and_then(Value::as_object)))),
        Value::Null => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(text: &str) -> String {
        read(text).unwrap_err()
    }

    #[test]
    fn a_state_without_resources_is_empty() {
        assert_eq!(
            read(r#"{"format_version":"1.0","terraform_version":"1.9.0"}"#).unwrap(),
            State::default()
        );
    }

    #[test]
    fn a_plan_is_refused_with_the_reason() {
        let message = err(r#"{"format_version":"1.2","planned_values":{"root_module":{}}}"#);
        assert!(message.contains("plan"), "{message}");
    }

    #[test]
    fn json_that_is_not_the_output_of_show_is_refused() {
        assert!(err("[]").contains("object"));
        assert!(err("{").contains("not JSON"));
        assert!(err(r#"{"values":{}}"#).contains("format_version"));
    }

    #[test]
    fn modules_data_sources_indexes_and_attributes_are_read() {
        let text = r#"{"format_version":"1.0","values":{"root_module":{
          "resources":[
            {"address":"aws_subnet.a[\"x\"]","mode":"managed","type":"aws_subnet","name":"a",
             "index":"x","values":{"id":"s-1","count":3,"gone":null,"on":true,
               "list":["p","q",1],"route":[{"cidr_block":"0.0.0.0/0"}]}},
            {"address":"data.aws_region.current","mode":"data","type":"aws_region",
             "name":"current","values":{}},
            {"address":"data.aws_organizations_policies_for_target.t","mode":"data",
             "type":"aws_organizations_policies_for_target","name":"t","values":{"ids":["p-1"]}}],
          "child_modules":[{"address":"module.m","resources":[
            {"address":"module.m.aws_vpc.v[0]","mode":"managed","type":"aws_vpc","name":"v",
             "index":0,"values":{}}]}]}}}"#;
        let state = read(text).unwrap();
        let addresses: Vec<_> = state.resources.iter().map(|r| r.address.as_str()).collect();
        assert_eq!(
            addresses,
            [
                "aws_subnet.a[\"x\"]",
                "data.aws_organizations_policies_for_target.t",
                "module.m.aws_vpc.v[0]"
            ]
        );
        let subnet = &state.resources[0];
        assert_eq!(subnet.index, Some(Index::Key("x".into())));
        assert_eq!(subnet.id(), Some("s-1"));
        assert_eq!(subnet.attrs.flag("on"), Some(true));
        assert_eq!(subnet.attrs.text("count"), None, "a number is not text");
        assert_eq!(subnet.attrs.int("count"), Some(3));
        assert_eq!(subnet.attrs.int("gone"), None, "a null is not kept");
        assert_eq!(subnet.attrs.texts("list"), ["p", "q"]);
        assert_eq!(subnet.attrs.blocks("route").len(), 1);
        assert_eq!(state.resources[2].index, Some(Index::Count(0)));
    }

    #[test]
    fn a_resource_without_its_address_is_refused() {
        let text = r#"{"format_version":"1.0","values":{"root_module":{"resources":[
            {"mode":"managed","type":"aws_vpc","name":"v"}]}}}"#;
        assert!(err(text).contains("`address`"));
    }
}
