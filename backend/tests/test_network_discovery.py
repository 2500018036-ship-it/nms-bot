import base64
import ipaddress
import os
from unittest.mock import patch
import unittest

from app.dashboard.credentials import CredentialVault
from app.dashboard.network_discovery import classify
from app.dashboard.platform import Forbidden
import test_dashboard_sessions as helpers


class DiscoveryTests(unittest.TestCase):
    setUp = helpers.SessionAPITests.setUp
    tearDown = helpers.SessionAPITests.tearDown

    def test_pending_approval_enrolls_once_and_assigns_encrypted_profile(self):
        controller = self.server.platform.network_discovery
        profile = {**CredentialVault.EMPTY['snmp'], 'version': 'v2c', 'community': 'unit-test'}
        network = ipaddress.ip_network('192.168.20.0/24')
        admin = {'user': {'username': 'admin', 'role': 'Administrator'}}
        viewer = {'user': {'username': 'viewer', 'role': 'Viewer'}}
        data = {'hostname': 'router', 'sys_name': 'router', 'sys_descr': 'MikroTik',
                'sys_object_id': '1.3.6.1.4.1.14988.1', 'vendor': 'MikroTik', 'type': 'router'}
        with patch.object(controller, 'config', return_value=([(network, [profile])], None)), \
                patch('app.dashboard.network_discovery.neighbors', return_value={}), \
                patch.dict(os.environ, {'NMS_CREDENTIALS_KEY': base64.urlsafe_b64encode(b'd' * 32).decode()}):
            controller.persist([('192.168.20.7', 0, data)])
            self.assertEqual(controller.store.list('inventory'), [])
            row = controller.public(viewer)['devices'][0]
            self.assertIsNone(row['approved'])
            with self.assertRaises(Forbidden):
                controller.approve(row['id'], viewer)
            result = controller.approve(row['id'], admin)
            self.assertEqual(controller.approve(row['id'], admin), result)
            item, = controller.store.list('inventory')
            self.assertTrue(item['enabled'])
            self.assertEqual(item['monitor_method'], 'snmp')
            self.assertEqual(controller.vault.collector_credentials('inventory', item['id'])['snmp'], profile)
            self.assertNotIn('unit-test', str(controller.public(viewer)))

    def test_enterprise_classification(self):
        self.assertEqual(classify('1.3.6.1.4.1.9.1.1', 'Catalyst 2960'), ('Cisco', 'switch'))
        self.assertEqual(classify('1.3.6.1.4.1.14988.1', 'RouterOS'), ('MikroTik', 'router'))
        self.assertEqual(classify('', 'Dell PowerEdge R710'), ('Dell', 'server'))

    def test_verified_router_neighbor_can_be_approved_for_icmp(self):
        controller = self.server.platform.network_discovery
        admin = {'user': {'username': 'admin', 'role': 'Administrator'}}
        env = {'NMS_DISCOVERY_ROUTER': '192.168.10.1', 'NMS_DISCOVERY_ROUTER_SUBNETS': '192.168.0.0/24'}
        data = {'hostname': '', 'vendor': 'TP-Link', 'model': 'TL-WR820N', 'type': 'router',
                'method': 'icmp', 'snmp_mac': '20:E1:5D:91:53:DC'}
        with patch.dict(os.environ, env):
            controller.persist([('192.168.0.1', None, data)])
            candidate, = controller.public(admin)['devices']
            self.assertTrue(candidate['can_approve'])
            self.assertIsNone(candidate['approved'])
            outcome = controller.approve(candidate['id'], admin)
            device = controller.store.get('inventory', outcome['id'])
            self.assertEqual(device['monitor_method'], 'icmp')
            self.assertEqual(device['model'], 'TL-WR820N')
