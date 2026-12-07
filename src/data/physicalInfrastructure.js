export const physicalInfrastructureTypes = Object.freeze([
  'router', 'switch', 'firewall', 'access-point',
  'server', 'hypervisor', 'container-host',
])

export function isPhysicalInfrastructure(device) {
  return Boolean(device)
    && !device.parent_id
    && (device.component_kind ?? 'physical') === 'physical'
    && device.follow_dhcp !== true
    && physicalInfrastructureTypes.includes(device.type)
}

export function physicalInfrastructureDevices(inventory = []) {
  return inventory.filter(isPhysicalInfrastructure)
}
