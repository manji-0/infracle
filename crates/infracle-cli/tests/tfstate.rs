//! Reading the JSON of `terraform show -json`. The module is read here by its path, as the helper of the import
//! tests does (`common/unmarked.rs`).

#[path = "../src/tfstate.rs"]
mod tfstate;

use infracle_core::terraform::state::*;
use tfstate::*;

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
