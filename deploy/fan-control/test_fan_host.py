import subprocess
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import call, patch

import fan_host


class FanHostTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.policy = {'asset_id': 'r710', 'min_speed': 40, 'warning_c': 65,
                       'critical_c': 75, 'required_temperatures': ['CPU Temp']}
        self.enterContext(patch.object(fan_host, 'ROOT', self.root))
        self.enterContext(patch.object(fan_host, 'policy', return_value=self.policy))
        self.ipmi = self.enterContext(patch.object(fan_host, 'ipmi'))
        fan_host.write('guard.json', '{"at": %s, "health": "ok"}' % time.time())

    def manual(self, speed):
        return fan_host.command({'asset_id': 'r710', 'action': 'manual', 'speed': speed})

    def test_sensor_units_and_hardware_critical_override(self):
        raw = ('Fan 1 | 3840 | RPM | ok | na | na | na | na | na | na\n'
               'CPU Temp | 67 | degrees C | ok | na | na | na | 63 | 66 | na\n'
               'PSU | 0x1 | discrete | 0x0180 | na | na | na | na | na | na')
        rows = fan_host.parse_sensors(raw)
        self.assertEqual([row['kind'] for row in rows], ['fan', 'temperature', 'hardware'])
        self.assertEqual(fan_host.health(rows, self.policy), 'critical')
        self.assertEqual(rows[0]['value'], 3840)

    def test_no_control_below_minimum_or_for_invalid_steps(self):
        for speed in (20, 30, 42, 110, True, '40'):
            self.assertEqual(self.manual(speed)['result'], 'speed_blocked')
        self.ipmi.assert_not_called()

    def test_coretemp_completeness_and_critical_value(self):
        directory = self.root / 'hwmon1'
        directory.mkdir()
        (directory / 'name').write_text('coretemp\n')
        (directory / 'temp1_label').write_text('Core 0\n')
        channel = directory / 'temp1_input'
        channel.write_text('36000\n')
        self.policy['min_coretemp_sensors'] = 2
        raw = ('Fan 1 | 4560 | RPM | ok | na | na | na | na | na | na\n'
               'CPU Temp | 36 | degrees C | ok | na | na | na | na | na | na')
        with patch.object(fan_host, 'HWMON', self.root):
            rows = fan_host.parse_sensors(raw) + fan_host.cpu_temperatures(3)
            self.assertEqual(rows[-1]['value'], 36)
            self.assertEqual(fan_host.health(rows, self.policy), 'unknown')
            channel.write_text('80000\n')
            rows = fan_host.parse_sensors(raw) + fan_host.cpu_temperatures(3)
            self.assertEqual(fan_host.health(rows, self.policy), 'critical')

    def test_exact_raw_bytes(self):
        self.policy['min_speed'] = 20
        for speed in fan_host.SPEEDS:
            with self.subTest(speed=speed):
                self.ipmi.reset_mock()
                self.assertEqual(self.manual(speed)['speed'], speed)
                self.assertEqual(self.ipmi.call_args_list, [
                    call('raw', '0x30', '0x30', '0x01', '0x00'),
                    call('raw', '0x30', '0x30', '0x02', '0xff', f'0x{speed:02x}'),
                ])

    def test_partial_manual_failure_restores_auto(self):
        self.ipmi.side_effect = ['', subprocess.TimeoutExpired('ipmitool', 5), '']
        self.assertEqual(self.manual(80)['result'], 'manual_failed_auto')
        self.ipmi.assert_called_with('raw', '0x30', '0x30', '0x01', '0x01')

    def test_stale_guard_sample_rejects_manual(self):
        fan_host.write('guard.json', '{"at": 1, "health": "ok"}')
        self.assertEqual(self.manual(80)['result'], 'unsafe')
        self.ipmi.assert_called_once_with('raw', '0x30', '0x30', '0x01', '0x01')

    def test_guard_critical_reverts_manual(self):
        fan_host.set_state('manual', 40, 'manual_applied')
        self.ipmi.return_value = ('CPU Temp | 80 | degrees C | ok | na | na | na | na | na | na\n'
                                  'Fan 1 | 3840 | RPM | ok | na | na | na | na | na | na')
        fan_host.refresh()
        self.assertEqual(fan_host.state()['result'], 'guard_auto')
        self.ipmi.assert_called_with('raw', '0x30', '0x30', '0x01', '0x01')

    def test_emergency_auto_independent_of_sensor_sample(self):
        (self.root / 'guard.json').unlink()
        result = fan_host.command({'asset_id': 'r710', 'action': 'emergency'})
        self.assertEqual(result['mode'], 'auto')
        self.ipmi.assert_called_once_with('raw', '0x30', '0x30', '0x01', '0x01')


if __name__ == '__main__':
    unittest.main()
