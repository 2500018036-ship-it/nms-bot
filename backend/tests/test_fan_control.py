import unittest
from unittest.mock import AsyncMock, Mock, patch

from app.dashboard.fan_control import FanControl
from app.dashboard.platform import Forbidden


class FanControlTests(unittest.TestCase):
    def setUp(self):
        self.store = Mock()
        self.fan = FanControl(self.store)
        self.fan.read_snmp = AsyncMock(return_value={'sample': {'health': 'ok'}})
        self.fan.ipmi = AsyncMock(return_value={'result': 'manual_applied'})
        self.admin = {'user': {'role': 'Server Administrator', 'username': 'admin'}}
        self.viewer = {'user': {'role': 'Viewer', 'username': 'viewer'}}
        self.enterContext(patch.dict('os.environ', {
            'FAN_PROXMOX_HOST': 'r710.example.test', 'FAN_ASSET_ID': 'r710',
        }))

    def test_session_and_role(self):
        with self.assertRaises(Forbidden):
            self.fan.get(None)
        with self.assertRaises(Forbidden):
            self.fan.post({'action': 'emergency'}, self.viewer)
        self.fan.ipmi.assert_not_awaited()
        self.assertFalse(self.fan.get(self.viewer)['can_control'])

    def test_confirmed_manual_audited_and_sent_to_configured_host(self):
        with self.assertRaises(ValueError):
            self.fan.post({'action': 'manual', 'speed': 60, 'confirmed': False}, self.admin)
        self.fan.post({'action': 'manual', 'speed': 60, 'confirmed': True}, self.admin)
        self.fan.ipmi.assert_awaited_once_with('r710.example.test', 'r710', 'manual', 60)
        self.assertEqual(self.store.log.call_count, 2)

    def test_unhealthy_snmp_blocks_manual_but_emergency_is_sent(self):
        self.fan.read_snmp.return_value = {'sample': {'health': 'critical'}}
        result = self.fan.post({'action': 'manual', 'speed': 60, 'confirmed': True}, self.admin)
        self.assertEqual(result['result'], 'unsafe')
        self.fan.ipmi.assert_not_awaited()
        self.fan.post({'action': 'emergency'}, self.admin)
        self.fan.ipmi.assert_awaited_once_with('r710.example.test', 'r710', 'emergency', None)
