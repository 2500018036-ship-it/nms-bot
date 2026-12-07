import test from 'node:test'
import assert from 'node:assert/strict'
import {networkDeviceView} from '../src/data/networkDeviceView.js'
import {physicalInfrastructureDevices} from '../src/data/physicalInfrastructure.js'
test('network filter separates devices and uses readable names instead of internal IDs',()=>{
 const core={interfaces:[{sourceId:'inventory_inv_a',name:'ether1'},{sourceId:'inventory_inv_b',name:'port1'}],traffic:[{sourceId:'inventory_inv_a',name:'ether1',rx:9},{sourceId:'inventory_inv_b',name:'port1',rx:20}],services:[]}
 const inventory=[{id:'inv_a',host:'192.168.20.1',name:'Router utama',type:'router',enabled:true,monitor_method:'snmp'},{id:'inv_b',host:'192.168.10.26',name:'Switch Cisco',type:'switch',enabled:true,monitor_method:'snmp'}]
 const view=networkDeviceView(core,inventory,[],'inv_b')
 assert.equal(view.interfaces.length,1);assert.equal(view.traffic[0].rx,20);assert.equal(view.interfaces[0].sourceName,'Switch Cisco')
 assert.equal(networkDeviceView(core,[],[],'').traffic.length,0)
})

test('network picker excludes DHCP clients, generic assets and web services',()=>{
 const core={interfaces:[{sourceId:'inventory_inv_router',name:'ether1'},{sourceId:'inventory_inv_phone',name:'wlan0'}],traffic:[{sourceId:'inventory_inv_router',name:'ether1',rx:10},{sourceId:'inventory_inv_phone',name:'wlan0',rx:1}],services:[]}
 const inventory=[
  {id:'inv_router',host:'192.168.20.1',name:'Router utama',type:'router',enabled:true,monitor_method:'icmp'},
  {id:'inv_server',host:'192.168.20.20',name:'Proxmox',type:'hypervisor',enabled:true,monitor_method:'icmp'},
  {id:'inv_container_host',host:'192.168.20.21',name:'Docker host',type:'container-host',enabled:true,monitor_method:'ssh'},
  {id:'inv_dns',host:'192.168.20.53',name:'DNS',type:'dns',enabled:true,monitor_method:'dns'},
  {id:'inv_phone',host:'192.168.30.196',name:'iPhone',type:'phone',enabled:true,monitor_method:'icmp'},
  {id:'inv_vpn',host:'192.168.30.197',name:'VPN service',type:'vpn',enabled:true,monitor_method:'icmp'},
  {id:'inv_web',host:'cloud.example.test',name:'Cloud storage',type:'service',enabled:true,monitor_method:'http'},
  {id:'inv_generic',host:'192.168.30.195',name:'DHCP client',type:'generic',enabled:true,monitor_method:'icmp'},
 ]
 const view=networkDeviceView(core,inventory,[],'inv_phone')
 assert.deepEqual(view.devices.map(device=>device.id),['inv_router','inv_server','inv_container_host'])
 assert.equal(view.device.id,'inv_router')
 assert.deepEqual(view.interfaces.map(row=>row.name),['ether1'])
})

test('physical infrastructure picker contains only physical network devices and server hosts',()=>{
 const inventory=[
  {id:'gateway',name:'Gateway upstream hasil audit route',type:'router'},
  {id:'debian',name:'Debian Docker server',type:'server'},
  {id:'proxmox',name:'Proxmox node',type:'hypervisor'},
  {id:'mikrotik',name:'MikroTik gateway',type:'router'},
  {id:'switch',name:'Cisco SF200-24',type:'switch'},
  {id:'tlwr',name:'TLWR820N (DHCP)',type:'router',follow_dhcp:true},
  {id:'client',name:'ajilll (DHCP)',type:'computer',follow_dhcp:true},
  {id:'phone',name:'iPhone (DHCP)',type:'phone'},
  {id:'dns',name:'Technitium host',type:'dns'},
  {id:'cloud',name:'Cloud storage HTTPS',type:'service'},
  {id:'web',name:'Web HTTPS virtual host',type:'service'},
  {id:'vm',name:'VM server',type:'server',component_kind:'vm',parent_id:'proxmox'},
 ]
 assert.deepEqual(physicalInfrastructureDevices(inventory).map(device=>device.id),['gateway','debian','proxmox','mikrotik','switch'])
})
