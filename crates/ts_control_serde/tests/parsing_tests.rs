#![allow(missing_docs)]

use ts_control_serde::{MapResponse, Node};

#[test]
fn test_map_response_parse() {
    const TEST_MAP_RESPONSE: &str = include_str!("data/map_response.json");

    let resp = serde_json::from_str::<MapResponse>(TEST_MAP_RESPONSE)
        .expect("could not parse MapResponse");
    println!("{resp:#?}");
}

#[test]
fn test_node_parse() {
    const TEST_NODE: &str = include_str!("data/node.json");

    let node = serde_json::from_str::<Node>(TEST_NODE).expect("could not parse Node");
    println!("{node:#?}");
}

fn post_644bda6_ruleset_json(count: usize) -> String {
    const RULE: &str = r#"{"SrcIPs":["*"]}"#;
    let mut out = String::with_capacity(count * (RULE.len() + 1));
    for index in 0..count {
        if index > 0 {
            out.push(',');
        }
        out.push_str(RULE);
    }
    out
}

#[test]
fn post_644bda6_map_response_packet_filter_cross_rule_budget_aborts() {
    let max_rules = ts_packetfilter::wire::MAX_WIRE_FILTER_RULES;
    let json = format!(
        r#"{{"PacketFilter":[{}]}}"#,
        post_644bda6_ruleset_json(max_rules + 1)
    );
    let err = serde_json::from_str::<MapResponse<'_>>(&json).unwrap_err();
    assert!(
        err.to_string()
            .contains("packet filter wire budget exceeded"),
        "{err}"
    );
}

#[test]
fn post_644bda6_map_response_packet_filters_cross_ruleset_budget_aborts() {
    let max_rules = ts_packetfilter::wire::MAX_WIRE_FILTER_RULES;
    // Each set stays under the per-ruleset limit; their combined total exceeds the shared budget.
    let per_set = max_rules / 2 + 1;
    let json = format!(
        r#"{{"PacketFilters":{{"a":[{}],"b":[{}]}}}}"#,
        post_644bda6_ruleset_json(per_set),
        post_644bda6_ruleset_json(per_set)
    );
    let err = serde_json::from_str::<MapResponse<'_>>(&json).unwrap_err();
    assert!(
        err.to_string()
            .contains("packet filter wire budget exceeded"),
        "{err}"
    );
}
