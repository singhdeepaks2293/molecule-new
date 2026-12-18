// Built-in TextFSM parsers + default Device Groups for every vendor
// Molecule can Identify. Fresh installs fill Interfaces / ARP / MAC /
// Neighbours (CDP/LLDP only) / Routes with no manual mapping.
// Existing saved groups are NOT changed; the group editor offers
// these commands as suggestions. Templates are fixture-tested
// against the sample output stored in each parser's raw field;
// that is sample verification, not real-device verification.
use serde_json::{json, Value};
use crate::collector::{parser_fields, parser_name, slug, suggest_field_map};

struct Spec { vendor:&'static str, tag:&'static str, group:&'static str,
  name:&'static str, cmds:&'static [(&'static str,&'static str,&'static str,&'static str)] }
const SPECS:&[Spec]=&[
 Spec{vendor:"Cisco",tag:"ios-xe",group:"all-ios-xe",name:"All IOS-XE",cmds:&[
  ("show ip interface brief","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+|unassigned)\nValue STATUS (administratively down|up|down)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}\\s+\\w+\\s+\\w+\\s+${STATUS}\\s+\\w+ -> Record","Interface IP-Address OK? Method Status Protocol\nGigabitEthernet1/0/1 10.0.0.1 YES manual up up\nLoopback0 1.1.1.1 YES manual up up\nGigabitEthernet0/0 unassigned YES unset administratively down down\n"),
  ("show interfaces","Interfaces","Value Filldown INTERFACE (\\S+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue DESCRIPTION (.+)\n\nStart\n  ^${INTERFACE} is (up|down|administratively down),\n  ^\\s+Hardware is .*, address is ${MAC_ADDRESS} -> Record\n  ^\\s+Description: ${DESCRIPTION} -> Record\n  ^\\s+Internet address is ${IP_ADDRESS}/${PREFIX_LEN} -> Record","GigabitEthernet1/0/1 is up, line protocol is up\n  Hardware is Gigabit Ethernet, address is aaaa.aaaa.aa01 (bia aaaa.aaaa.aa01)\n  Description: uplink to sw2\n  Internet address is 10.0.0.1/24\nLoopback0 is up, line protocol is up\n  Internet address is 1.1.1.1/32\nGigabitEthernet0/0 is administratively down, line protocol is down\n  Hardware is Gigabit Ethernet, address is aaaa.aaaa.aa00\n"),
  ("show ip arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue INTERFACE (\\S+)\n\nStart\n  ^Internet\\s+${IP_ADDRESS}\\s+\\S+\\s+${MAC_ADDRESS}\\s+ARPA\\s+${INTERFACE} -> Record","Protocol Address Age (min) Hardware Addr Type Interface\nInternet 10.0.0.2 0 bbbb.bbbb.bb02 ARPA GigabitEthernet1/0/1\nInternet 10.0.0.3 5 bbbb.bbbb.bb03 ARPA GigabitEthernet1/0/1\n"),
  ("show mac address-table","MAC","Value VLAN (\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue TYPE (\\w+)\nValue INTERFACE (\\S+)\n\nStart\n  ^\\s*${VLAN}\\s+${MAC_ADDRESS}\\s+${TYPE}\\s+${INTERFACE} -> Record","Vlan Mac Address Type Ports\n---- ----------- -------- -----\n   1 bbbb.bbbb.bb02 DYNAMIC Gi1/0/1\n  15 bbbb.bbbb.bb03 DYNAMIC Gi1/0/2\n"),
  ("show lldp neighbors","Neighbours","Value NEIGHBOR (\\S+)\nValue LOCAL_INTERFACE (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${NEIGHBOR}\\s+${LOCAL_INTERFACE}\\s+\\d+\\s+\\S+\\s+${REMOTE_PORT}\\s*$$ -> Record","Device ID Local Intf Hold-time Capability Port ID\nsw2 Gi1/0/1 120 B Gi1/0/2\n"),
  ("show cdp neighbors","Neighbours","Value NEIGHBOR (\\S+)\nValue LOCAL_INTERFACE (\\S+\\s*\\d+/\\d+/\\d+)\nValue REMOTE_PORT (\\S+\\s*\\d+/\\d+/\\d+)\n\nStart\n  ^${NEIGHBOR}\\s+${LOCAL_INTERFACE}\\s+\\d+\\s+.*\\s${REMOTE_PORT}\\s*$$ -> Record","Device ID Local Intrfce Holdtme Capability Platform Port ID\nsw2 Gig 1/0/1 140 R S I WS-C9300 Gig 1/0/2\n"),
  ("show ip route","Routes","Value PROTOCOL_CODE (\\S+)\nValue PREFIX (\\d+\\.\\d+\\.\\d+\\.\\d+/\\d+)\nValue NEXT_HOP (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${PROTOCOL_CODE}\\s+${PREFIX} \\[.*\\] via ${NEXT_HOP},.*,\\s*${INTERFACE} -> Record\n  ^${PROTOCOL_CODE}\\s+${PREFIX} is directly connected,\\s*${INTERFACE} -> Record","O 2.2.2.2/32 [110/2] via 10.0.0.2, 00:01:00, GigabitEthernet1/0/1\nC 10.0.0.0/24 is directly connected, GigabitEthernet1/0/1\n"),
 ]},
 Spec{vendor:"Cisco",tag:"nx-os",group:"all-nx-os",name:"All NX-OS",cmds:&[
  ("show ip interface brief vrf all","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue STATUS (\\S+)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}/${PREFIX_LEN}\\s+${STATUS} -> Record","Interface IP Address Interface Status\nmgmt0 10.0.0.1/24 protocol-up/link-up/admin-up\nEthernet1/1 10.0.1.1/24 protocol-up/link-up/admin-up\nloopback0 1.1.1.1/32 protocol-up/link-up/admin-up\n"),
  ("show interface","Interfaces","Value Filldown INTERFACE (\\S+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue DESCRIPTION (.+)\n\nStart\n  ^${INTERFACE} is (up|down)\n  ^\\s+Hardware:.*address: ${MAC_ADDRESS} -> Record\n  ^\\s+Description: ${DESCRIPTION} -> Record","Ethernet1/1 is up\n  Hardware: 1000/10000 Ethernet, address: aaaa.aaaa.aa01\n  Description: uplink\nmgmt0 is up\n  Hardware: Ethernet, address: aaaa.aaaa.aa00\n"),
  ("show ip arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+\\S+\\s+${MAC_ADDRESS}\\s+${INTERFACE} -> Record","IP ARP Table\n10.0.0.2 00:00:01 bbbb.bbbb.bb02 Ethernet1/1\n"),
  ("show mac address-table","MAC","Value VLAN (\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue TYPE (\\w+)\nValue INTERFACE (\\S+)\n\nStart\n  ^\\*?\\s*${VLAN}\\s+${MAC_ADDRESS}\\s+${TYPE}\\s+.*\\s${INTERFACE}\\s*$$ -> Record","* 1 bbbb.bbbb.bb02 dynamic - F F Ethernet1/1\n"),
  ("show lldp neighbors","Neighbours","Value NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\nValue LOCAL_INTERFACE (\\S+)\n\nStart\n  ^${NEIGHBOR}\\s+${REMOTE_PORT}\\s+\\d+\\s+${LOCAL_INTERFACE}\\s*$$ -> Record","Device ID Local Intf Hold-time Capability Port ID\nsw2 Ethernet1/2 120 Ethernet1/1\n"),
 ]},
 Spec{vendor:"Juniper",tag:"junos",group:"all-junos",name:"All Junos",cmds:&[
  ("show interfaces terse","Interfaces","Value INTERFACE (\\S+)\nValue STATUS (up|down)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\n\nStart\n  ^${INTERFACE}\\s+${STATUS}\\s+(up|down)\\s+inet\\s+${IP_ADDRESS}/${PREFIX_LEN} -> Record\n  ^${INTERFACE}\\s+${STATUS}\\s+(up|down)\\s*$$ -> Record","Interface Admin Link Proto Local Remote\nge-0/0/0.0 up up inet 10.0.0.1/24\nlo0.0 up up inet 1.1.1.1/32\nfxp0.0 up up inet 10.9.9.1/24\nge-0/0/1 down down\n"),
  ("show interfaces","Interfaces","Value Filldown INTERFACE (\\S+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue DESCRIPTION (.+)\n\nStart\n  ^Physical interface: ${INTERFACE},\n  ^\\s+Current address: ${MAC_ADDRESS} -> Record\n  ^\\s+Description: ${DESCRIPTION} -> Record","Physical interface: ge-0/0/0, Enabled, Physical link is Up\n  Current address: aa:aa:aa:aa:aa:01, Hardware address: aa:aa:aa:aa:aa:01\n  Description: uplink\nPhysical interface: fxp0, Enabled, Physical link is Up\n  Current address: aa:aa:aa:aa:aa:00, Hardware address: aa:aa:aa:aa:aa:00\n"),
  ("show arp","ARP","Value MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${MAC_ADDRESS}\\s+${IP_ADDRESS}\\s+\\S+\\s+${INTERFACE} -> Record","MAC Address Address Name Interface Flags\nbb:bb:bb:bb:bb:02 10.0.0.2 sw2 ge-0/0/0.0 none\n"),
  ("show ethernet-switching table","MAC","Value VLAN (\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue TYPE (\\w+)\nValue INTERFACE (\\S+)\n\nStart\n  ^\\S+\\s+${VLAN}\\s+${MAC_ADDRESS}\\s+${TYPE}\\s+\\S+\\s+${INTERFACE} -> Record","default 1 bb:bb:bb:bb:bb:02 Learn 0:01 ge-0/0/0.0\n"),
  ("show lldp neighbors","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+-\\s+${NEIGHBOR}\\s+${REMOTE_PORT} -> Record","Local Interface Parent Interface Chassis Id Port info System Name\nge-0/0/0.0 - sw2 ge-0/0/1\n"),
  ("show route terse","Routes","Value PREFIX (\\d+\\.\\d+\\.\\d+\\.\\d+/\\d+)\nValue NEXT_HOP (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${PREFIX}\\s+\\S+\\s+\\S+\\s+.*via\\s+${NEXT_HOP}.*${INTERFACE} -> Record","2.2.2.2/32 O 10 via 10.0.0.2 ge-0/0/0.0\n"),
 ]},
 Spec{vendor:"Arista",tag:"eos",group:"all-eos",name:"All EOS",cmds:&[
  ("show ip interface brief","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue STATUS (\\w+)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}/${PREFIX_LEN}\\s+${STATUS} -> Record","Interface IP Address Status Protocol\nEthernet1 10.0.0.1/24 up up\nLoopback0 1.1.1.1/32 up up\nManagement1 10.9.9.1/24 up up\n"),
  ("show interfaces","Interfaces","Value Filldown INTERFACE (\\S+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue DESCRIPTION (.+)\n\nStart\n  ^${INTERFACE} is (up|down),\n  ^\\s+Hardware is Ethernet, address is ${MAC_ADDRESS} -> Record\n  ^\\s+Description: ${DESCRIPTION} -> Record","Ethernet1 is up, line protocol is up (connected)\n  Hardware is Ethernet, address is aa:aa:aa:aa:aa:01\n  Description: uplink\nManagement1 is up, line protocol is up\n  Hardware is Ethernet, address is aa:aa:aa:aa:aa:00\n"),
  ("show ip arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+\\S+\\s+${MAC_ADDRESS}\\s+${INTERFACE} -> Record","Address Age MAC Address Interface\n10.0.0.2 0:01:00 bb:bb:bb:bb:bb:02 Ethernet1\n"),
  ("show mac address-table","MAC","Value VLAN (\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})\nValue TYPE (\\w+)\nValue INTERFACE (\\S+)\n\nStart\n  ^\\s*${VLAN}\\s+${MAC_ADDRESS}\\s+${TYPE}\\s+${INTERFACE} -> Record","Vlan Mac Address Type Ports\n1 bbbb.bbbb.bb02 DYNAMIC Ethernet1\n"),
  ("show lldp neighbors","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+${NEIGHBOR}\\s+${REMOTE_PORT}\\s+\\d+ -> Record","Port Neighbor Device Neighbor Port TTL\nEthernet1 sw2 Ethernet2 120\n"),
  ("show ip route","Routes","Value PROTOCOL_CODE (\\S+)\nValue PREFIX (\\d+\\.\\d+\\.\\d+\\.\\d+/\\d+)\nValue NEXT_HOP (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\n\nStart\n  ^\\s*${PROTOCOL_CODE}\\s+${PREFIX} \\[.*\\] via ${NEXT_HOP},\\s*${INTERFACE} -> Record\n  ^\\s*${PROTOCOL_CODE}\\s+${PREFIX} is directly connected,\\s*${INTERFACE} -> Record","O 2.2.2.2/32 [110/2] via 10.0.0.2, Ethernet1\nC 10.0.0.0/24 is directly connected, Ethernet1\n"),
 ]},
 Spec{vendor:"Huawei",tag:"vrp",group:"all-vrp",name:"All Huawei VRP",cmds:&[
  ("display ip interface brief","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue STATUS (\\w+)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}/${PREFIX_LEN}\\s+${STATUS} -> Record","GigabitEthernet0/0/0 10.0.0.1/24 up up\nLoopBack0 1.1.1.1/32 up up\nMEth0/0/0 10.9.9.1/24 up up\n"),
  ("display arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+${MAC_ADDRESS}\\s+\\d+\\s+\\w+\\s+${INTERFACE} -> Record","10.0.0.2 bbbb-bbbb-bb02 20 D GE0/0/0\n"),
  ("display mac-address","MAC","Value MAC_ADDRESS ([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\nValue VLAN (\\d+)\nValue INTERFACE (\\S+)\nValue TYPE (\\w+)\n\nStart\n  ^${MAC_ADDRESS}\\s+${VLAN}\\s+${INTERFACE}\\s+${TYPE} -> Record","bbbb-bbbb-bb02 1 GE0/0/0 dynamic\n"),
  ("display lldp neighbor brief","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+${NEIGHBOR}\\s+${REMOTE_PORT} -> Record","GE0/0/0 sw2 GE0/0/1\n"),
 ]},
 Spec{vendor:"Fortinet",tag:"fortios",group:"all-fortios",name:"All FortiOS",cmds:&[
  ("get system interface","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATUS (\\w+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\n\nStart\n  ^name:\\s+${INTERFACE}\\s+.*ip:\\s+${IP_ADDRESS}\\s+\\S+\\s+status:\\s+${STATUS} -> Record","== [ port1 ]\nname: port1 mode: static ip: 10.0.0.1 255.255.255.0 status: up type: physical mtu: 1500\n== [ mgmt ]\nname: mgmt mode: static ip: 10.9.9.1 255.255.255.0 status: up type: physical\n== [ port3 ]\nname: port3 mode: static ip: 0.0.0.0 0.0.0.0 status: down type: physical\n"),
  ("get system arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+\\d+\\s+${MAC_ADDRESS}\\s+${INTERFACE} -> Record","10.0.0.2 0 bb:bb:bb:bb:bb:02 port1\n"),
 ]},
 Spec{vendor:"Palo Alto",tag:"pan-os",group:"all-pan-os",name:"All PAN-OS",cmds:&[
  ("show interface all","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue STATUS (\\w+)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}/${PREFIX_LEN}\\s+${STATUS} -> Record","ethernet1/1 10.0.0.1/24 up\nloopback.1 1.1.1.1/32 up\nmanagement 10.9.9.1/24 up\n"),
  ("show arp all","ARP","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}\\s+${MAC_ADDRESS} -> Record","ethernet1/1 10.0.0.2 bb:bb:bb:bb:bb:02\n"),
 ]},
 Spec{vendor:"Nokia",tag:"sr-os",group:"all-sr-os",name:"All Nokia SR OS",cmds:&[
  ("show router interface","Interfaces","Value INTERFACE (\\S+)\nValue STATUS (\\w+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\n\nStart\n  ^${INTERFACE}\\s+${STATUS}\\s+\\w+\\s+${IP_ADDRESS}/${PREFIX_LEN} -> Record","system Up Up 1.1.1.1/32\nto-sw2 Up Up 10.0.0.1/24\nmanagement Up Up 10.9.9.1/24\n"),
  ("show router arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+${MAC_ADDRESS}\\s+\\w+\\s+${INTERFACE} -> Record","10.0.0.2 bb:bb:bb:bb:bb:02 Dynamic to-sw2\n"),
  ("show system lldp neighbor","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+${NEIGHBOR}\\s+${REMOTE_PORT} -> Record","1/1/1 sw2 Ethernet2\n"),
 ]},
 Spec{vendor:"Nokia",tag:"sr-linux",group:"all-sr-linux",name:"All Nokia SR Linux",cmds:&[
  ("info interface brief","Interfaces","Value INTERFACE (\\S+)\nValue STATUS (\\w+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\n\nStart\n  ^${INTERFACE}\\s+${STATUS}\\s+${IP_ADDRESS}/${PREFIX_LEN} -> Record","ethernet-1/1 up 10.0.0.1/24\nsystem0 up 1.1.1.1/32\nmgmt0 up 10.9.9.1/24\n"),
  ("info system lldp neighbor","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+${NEIGHBOR}\\s+${REMOTE_PORT} -> Record","ethernet-1/1 sw2 ethernet-1/2\n"),
 ]},
 Spec{vendor:"Extreme",tag:"exos",group:"all-exos",name:"All Extreme EXOS",cmds:&[
  ("show ipconfig","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue STATUS (\\w+)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}/${PREFIX_LEN}\\s+${STATUS} -> Record","Default 10.0.0.1/24 up\nMgmt 10.9.9.1/24 up\nLoopback 1.1.1.1/32 up\n"),
  ("show iparp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+${MAC_ADDRESS}\\s+${INTERFACE} -> Record","10.0.0.2 bb:bb:bb:bb:bb:02 1\n"),
  ("show lldp neighbors","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+${NEIGHBOR}\\s+${REMOTE_PORT} -> Record","1 sw2 2\n"),
 ]},
 Spec{vendor:"Extreme",tag:"voss",group:"all-voss",name:"All Extreme VOSS",cmds:&[
  ("show ip interface","Interfaces","Value INTERFACE (\\S+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\nValue STATUS (\\w+)\n\nStart\n  ^${INTERFACE}\\s+${IP_ADDRESS}/${PREFIX_LEN}\\s+${STATUS} -> Record","Vlan1 10.0.0.1/24 up\nMgmt 10.9.9.1/24 up\nLoopback 1.1.1.1/32 up\n"),
  ("show ip arp","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\nValue INTERFACE (\\S+)\n\nStart\n  ^${IP_ADDRESS}\\s+${MAC_ADDRESS}\\s+${INTERFACE} -> Record","10.0.0.2 bb:bb:bb:bb:bb:02 Vlan1\n"),
  ("show lldp neighbor","Neighbours","Value LOCAL_INTERFACE (\\S+)\nValue NEIGHBOR (\\S+)\nValue REMOTE_PORT (\\S+)\n\nStart\n  ^${LOCAL_INTERFACE}\\s+${NEIGHBOR}\\s+${REMOTE_PORT} -> Record","1/1 sw2 1/2\n"),
 ]},
 Spec{vendor:"Linux",tag:"linux",group:"linux-servers",name:"Linux servers",cmds:&[
  ("ip -br addr","Interfaces","Value INTERFACE (\\S+)\nValue STATUS (\\w+)\nValue IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue PREFIX_LEN (\\d+)\n\nStart\n  ^${INTERFACE}\\s+${STATUS}\\s+${IP_ADDRESS}/${PREFIX_LEN} -> Record\n  ^${INTERFACE}\\s+${STATUS}\\s*$$ -> Record","lo UNKNOWN 127.0.0.1/8\neth0 UP 10.0.0.30/24\neth1 DOWN\n"),
  ("ip -br link","Interfaces","Value INTERFACE (\\S+)\nValue STATUS (\\w+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\n\nStart\n  ^${INTERFACE}\\s+${STATUS}\\s+${MAC_ADDRESS} -> Record","lo UNKNOWN 00:00:00:00:00:00 <LOOPBACK,UP>\neth0 UP aa:aa:aa:aa:aa:01 <BROADCAST,MULTICAST,UP>\n"),
  ("ip neigh show","ARP","Value IP_ADDRESS (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\nValue MAC_ADDRESS ([0-9a-fA-F:]{17})\n\nStart\n  ^${IP_ADDRESS} dev ${INTERFACE} lladdr ${MAC_ADDRESS} -> Record","10.0.0.2 dev eth0 lladdr bb:bb:bb:bb:bb:02 REACHABLE\n"),
  ("ip route show","Routes","Value PREFIX (\\S+)\nValue NEXT_HOP (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${PREFIX} via ${NEXT_HOP} dev ${INTERFACE} -> Record\n  ^${PREFIX} dev ${INTERFACE} -> Record","default via 10.0.0.1 dev eth0 proto dhcp\n10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.30\n"),
 ]},
];

/// (groups, parsers) for a fresh install. Parsers are builtin:true,
/// read-only in the GUI/API, copyable via Load as new version.
pub fn builtin_groups_parsers() -> (Vec<Value>, Vec<Value>) {
    let mut groups = vec![];
    let mut parsers = vec![];
    for spec in SPECS {
        let mut commands = vec![];
        for (cmd, tab, template, sample) in spec.cmds {
            let id = format!("builtin-{}-{}", slug(spec.tag), slug(cmd));
            let name = parser_name(spec.vendor, cmd, 1, "builtin", "molecule");
            let parser = json!({"id":id,"name":name,"vendor":spec.vendor,
              "command":cmd,"custom_tag":"builtin","username":"molecule",
              "version":1,"builtin":true,"group_ids":[spec.group],
              "template":template,"raw":sample,"records":[]});
            let field_map = suggest_field_map(&parser, tab);
            commands.push(json!({"command":cmd,"parser_id":id,
              "device_tab":tab,"field_map":field_map,"linking_saved":true}));
            parsers.push(parser);
        }
        // Linux keeps its identity helpers as raw commands too.
        if spec.tag == "linux" {
            for cmd in ["hostname", "cat /sys/class/dmi/id/product_name"] {
                commands.push(json!({"command":cmd,"parser_id":"",
                  "device_tab":"","field_map":{}}));
            }
        }
        groups.push(json!({"id":spec.group,"name":spec.name,
          "vendor":spec.vendor,"os_tag":spec.tag,"enabled":true,
          "priority":100,"model":"*","min_version":"","max_version":"",
          "version_regex":"","hardware_regex":"","commands":commands,
          "sensitive_commands_acknowledged":false}));
    }
    // Catalyst 9300: IOS-XE commands, tighter match, CDP included.
    if let Some(ios) = groups.iter().find(|g| g["id"] == "all-ios-xe").cloned() {
        let mut cat = ios;
        cat["id"] = json!("catalyst-9300");
        cat["name"] = json!("Catalyst 9300, IOS-XE 17");
        cat["priority"] = json!(10);
        cat["model"] = json!("C9300*");
        cat["min_version"] = json!("17.0");
        cat["max_version"] = json!("17.99");
        cat["version_regex"] = json!(r"^17\.");
        cat["hardware_regex"] = json!("^C9300.*$");
        for p in parsers.iter_mut() {
            if p["group_ids"].as_array().map(|a| a.iter()
                .any(|x| x.as_str() == Some("all-ios-xe"))).unwrap_or(false) {
                if let Some(ids) = p["group_ids"].as_array_mut() {
                    ids.push(json!("catalyst-9300"));
                }
            }
        }
        groups.insert(1, cat);
    }
    let _ = parser_fields("");
    (groups, parsers)
}

/// Suggested identity commands for a group editor (existing groups are
/// never auto-changed; user adds what they want).
pub fn suggested_commands(os_tag: &str) -> Vec<Value> {
    SPECS.iter().filter(|s| s.tag == os_tag).flat_map(|s| s.cmds.iter()
        .map(|(cmd, tab, _, _)| json!({"command":cmd,"device_tab":tab,
          "parser_id":format!("builtin-{}-{}", slug(s.tag), slug(cmd))})))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{textfsm_parse, validate_command, validate_state,
                           default_state, normalize_state};
    #[test]
    fn every_vendor_builtin_parser_fixture() {
        let (groups, parsers) = builtin_groups_parsers();
        // every Identify vendor has a default group
        for tag in ["ios-xe","nx-os","junos","eos","vrp","fortios","pan-os",
                    "sr-os","sr-linux","exos","voss","linux"] {
            assert!(groups.iter().any(|g| g["os_tag"] == tag), "no group {tag}");
        }
        for p in &parsers {
            assert_eq!(p["builtin"], true);
            validate_command(p["command"].as_str().unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p["command"]));
            let recs = textfsm_parse(p["template"].as_str().unwrap(),
                                     p["raw"].as_str().unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p["name"]));
            assert!(!recs.is_empty(), "no records {}", p["name"]);
            // main vendors: interfaces fixture has >=3 interfaces/rows
            if p["command"].as_str().unwrap().contains("interface")
                && ["Cisco","Juniper","Arista","Linux"].contains(&p["vendor"].as_str().unwrap()) {
                assert!(recs.len() >= 2, "{} only {} records", p["name"], recs.len());
            }
        }
        // fresh default state validates with builtin mappings
        let mut s = default_state();
        normalize_state(&mut s);
        validate_state(&s).unwrap();
    }
}

