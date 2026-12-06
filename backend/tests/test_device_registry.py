import json
import os
import tempfile
import unittest
from unittest.mock import patch

from app.config import Settings
from app.dashboard.platform import Platform


class DeviceRegistryTests(unittest.TestCase):
    def test_registry_classifies_hardware_clients_and_service_urls(self):
        targets = {
            'router': {'name': 'Router', 'host': '192.168.20.1', 'kind': 'icmp', 'type': 'router'},
            'server': {'name': 'Proxmox', 'host': '192.168.20.20', 'kind': 'icmp', 'type': 'hypervisor'},
            'phone': {'name': 'iPhone', 'host': '192.168.30.196', 'kind': 'icmp', 'type': 'phone'},
            'cloud': {'name': 'Cloud storage', 'url': 'https://cloud.example.test/', 'kind': 'web'},
        }
        config = Settings('x', frozenset(), '', ('m',), targets=targets)
        with tempfile.TemporaryDirectory() as directory:
            store = Platform(directory, config)
            store.sync_inventory()

            inventory = {item['host']: item['type'] for item in store.list('inventory')}
            self.assertEqual(inventory, {
                '192.168.20.1': 'router',
                '192.168.20.20': 'hypervisor',
                '192.168.30.196': 'phone',
                'cloud.example.test': 'service',
            })

            # Upgrade only the generic records created by the older registry.
            with store.db() as db:
                rows = db.execute("SELECT id,payload FROM objects WHERE collection='inventory'").fetchall()
                for identity, payload in rows:
                    value = json.loads(payload)
                    value['type'] = 'generic'
                    db.execute("UPDATE objects SET payload=? WHERE collection='inventory' AND id=?",
                               (json.dumps(value), identity))
            store.sync_inventory()
            self.assertEqual({item['host']: item['type'] for item in store.list('inventory')}, inventory)

    def test_proxmox_address_change_reuses_old_inventory_identity(self):
        old_targets = {
            'host_proxmox': {'name':'Proxmox node (ICMP)','host':'192.168.20.200','kind':'icmp','type':'hypervisor'},
            'proxmox': {'name':'Proxmox HTTPS','url':'https://192.168.20.200:8006/','kind':'web'},
        }
        new_targets = {
            'host_proxmox': {'name':'Proxmox node (ICMP)','host':'192.168.20.20','kind':'icmp','type':'hypervisor'},
            'proxmox': {'name':'Proxmox HTTPS','url':'https://192.168.20.20:8006/','kind':'web'},
        }
        with tempfile.TemporaryDirectory() as directory:
            store=Platform(directory,Settings('x',frozenset(),'',('m',),targets=old_targets))
            store.sync_inventory()
            identity=next(item['id'] for item in store.list('inventory') if item['host']=='192.168.20.200')
            store.config=Settings('x',frozenset(),'',('m',),targets=new_targets)
            store.sync_inventory()
            pve=[item for item in store.list('inventory') if item['type']=='hypervisor']
            self.assertEqual(len(pve),1)
            self.assertEqual(pve[0]['host'],'192.168.20.20')
            self.assertEqual(pve[0]['id'],identity)

    def test_seeded_proxmox_portal_url_moves_off_retired_address(self):
        targets={'proxmox':{'name':'Proxmox HTTPS','url':'https://192.168.20.200:8006/','kind':'web'}}
        config=Settings('x',frozenset(),'',('m',),targets=targets)
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ,{'PROXMOX_HOST':'192.168.20.200','PROXMOX_PORT':'8006'},clear=False):
                store=Platform(directory,config)
            old=next(item for item in store.list('integrations') if item['collector']=='proxmox_resources')
            self.assertEqual(old['url'],'https://192.168.20.200:8006/')
            with patch.dict(os.environ,{'PROXMOX_HOST':'192.168.20.20','PROXMOX_PORT':'8006'},clear=False):
                Platform(directory,config)
            new=next(item for item in store.list('integrations') if item['collector']=='proxmox_resources')
            self.assertEqual(new['url'],'https://192.168.20.20:8006/')


if __name__ == '__main__':
    unittest.main()
