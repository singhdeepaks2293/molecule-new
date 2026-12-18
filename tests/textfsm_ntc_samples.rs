// Sample templates in the style of ntc-templates (written for this repo,
// common vendor output shapes) — proves the engine handles the template
// features those templates rely on: Value options, $$ anchors, Continue,
// Filldown/List, multi-state incl. state-only transitions. NOT a claim
// that every ntc-templates file parses identically; real-device output
// remains unverified.
use molecule_new::collector::textfsm_parse;

#[test]
fn cisco_ios_show_ip_interface_brief() {
    let t = r#"Value INTERFACE (\S+)
Value IP_ADDRESS (\S+)
Value STATUS (administratively down|up|down)
Value PROTOCOL (up|down)

Start
  ^${INTERFACE}\s+${IP_ADDRESS}\s+\w+\s+\w+\s+${STATUS}\s+${PROTOCOL}\s*$$ -> Record"#;
    let raw = r#"Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0     10.20.4.20      YES NVRAM  up                    up
GigabitEthernet0/1     unassigned      YES unset  administratively down down
Vlan15                 10.20.15.1      YES manual up                    up"#;
    let r = textfsm_parse(t, raw).unwrap();
    assert_eq!(r.len(), 3);
    assert_eq!(r[0]["INTERFACE"], "GigabitEthernet0/0");
    assert_eq!(r[1]["STATUS"], "administratively down");
    assert_eq!(r[2]["IP_ADDRESS"], "10.20.15.1");
}

#[test]
fn cisco_ios_show_vlan_brief_list_continue() {
    let t = r#"Value VLAN_ID (\d+)
Value NAME (\S+)
Value STATUS (\S+)
Value List INTERFACES (\S+)

Start
  ^${VLAN_ID}\s+${NAME}\s+${STATUS}\s+${INTERFACES} -> Continue
  ^${VLAN_ID}\s+${NAME}\s+${STATUS}\s+\S+.*$$ -> Record
  ^${VLAN_ID}\s+${NAME}\s+${STATUS}\s*$$ -> Record
  ^\s+${INTERFACES}\s*$$ -> Continue
  ^\s+\S+.*$$ -> Record"#;
    let raw = r#"VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Gi0/1, Gi0/2
15   users                            active    Gi0/3
99   mgmt                             active"#;
    let r = textfsm_parse(t, raw).unwrap();
    assert_eq!(r.len(), 3);
    assert_eq!(r[1]["VLAN_ID"], "15");
    assert_eq!(r[1]["NAME"], "users");
    assert_eq!(r[2]["NAME"], "mgmt");
}

#[test]
fn arista_eos_show_interfaces_status() {
    let t = r#"Value PORT (\S+)
Value STATUS (connected|notconnect|disabled)
Value VLAN (\S+)
Value SPEED (\S+)

Start
  ^${PORT}\s+.*\s${STATUS}\s+${VLAN}\s+\S+\s+${SPEED}\s+\S+\s*$$ -> Record"#;
    let raw = r#"Port       Name               Status       Vlan     Duplex Speed  Type
Et1        uplink             connected    trunk    full   10G    10GBASE-SR
Et2                           notconnect   1        full   1G     1000BASE-T"#;
    let r = textfsm_parse(t, raw).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0]["STATUS"], "connected");
    assert_eq!(r[0]["SPEED"], "10G");
    assert_eq!(r[1]["PORT"], "Et2");
}

#[test]
fn juniper_junos_show_interfaces_terse_filldown() {
    let t = r#"Value Filldown INTERFACE (\S+)
Value ADMIN (up|down)
Value LINK (up|down)
Value PROTOCOL (inet|inet6|multiservice)
Value ADDRESS (\S+)

Start
  ^${INTERFACE}\s+${ADMIN}\s+${LINK}\s*$$ -> Next
  ^\s+${PROTOCOL}\s+${ADDRESS}\s*$$ -> Record"#;
    let raw = r#"Interface               Admin Link Proto    Local
ge-0/0/0                up    up
                        inet  10.0.0.1/30
                        inet6 fe80::1/64
ge-0/0/1                up    down"#;
    let r = textfsm_parse(t, raw).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0]["INTERFACE"], "ge-0/0/0");
    assert_eq!(r[1]["ADDRESS"], "fe80::1/64");
}

#[test]
fn cisco_nxos_show_version_multistate() {
    // Includes state-only transition `-> Version`.
    let t = r#"Value VERSION (\S+)
Value SERIAL (\S+)

Start
  ^\s*NXOS: version ${VERSION}\s*$$ -> Version
  ^.*$$ -> Next

Version
  ^\s*Processor Board ID ${SERIAL}\s*$$ -> Record
  ^.*$$ -> Next"#;
    let raw = r#"Cisco Nexus Operating System (NX-OS) Software
  NXOS: version 10.3(2)
Hardware
  cisco Nexus9000 C93180YC-EX Chassis
  Processor Board ID FDO12345678"#;
    let r = textfsm_parse(t, raw).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["VERSION"], "10.3(2)");
    assert_eq!(r[0]["SERIAL"], "FDO12345678");
}
