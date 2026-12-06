import tempfile
import unittest
from types import SimpleNamespace

from app.alerts.engine import Alerts
from app.alerts.outbox import Outbox
from app.monitoring.server_health import conditions, rates
from app.storage.database import Database


class ServerHealthTests(unittest.TestCase):
    def test_rates_use_counter_deltas_and_ignore_resets(self):
        previous = {
            'at': 1000, 'system': {'uptime': 900, 'cpu_total': 1000, 'cpu_idle': 800,
                                  'ram_total': 1000, 'ram_used': 400, 'swap_total': 100,
                                  'swap_used': 10},
            'network': {'interfaces': [{'name': 'bond0', 'rx_bytes': 1000, 'tx_bytes': 2000,
                                        'rx_errors': 1, 'tx_errors': 0,
                                        'rx_dropped': 3, 'tx_dropped': 1}]},
            'storage': {'disks': [{'name': 'sda', 'read_bytes': 100, 'write_bytes': 200,
                                   'activity_ms': 10}]},
        }
        current = {
            'at': 1010, 'system': {'uptime': 910, 'cpu_total': 2000, 'cpu_idle': 1600,
                                   'ram_total': 1000, 'ram_used': 500, 'swap_total': 100,
                                   'swap_used': 20},
            'network': {'interfaces': [{'name': 'bond0', 'rx_bytes': 2500, 'tx_bytes': 4000,
                                        'rx_errors': 2, 'tx_errors': 0,
                                        'rx_dropped': 4, 'tx_dropped': 2}]},
            'storage': {'disks': [{'name': 'sda', 'read_bytes': 300, 'write_bytes': 500,
                                   'activity_ms': 60}]},
        }
        result = rates(current, previous)
        self.assertEqual(result['system']['cpu'], 20)
        self.assertEqual(result['system']['memory'], 50)
        self.assertEqual(result['system']['swap'], 20)
        self.assertEqual(result['network']['interfaces'][0]['rx_bytes_rate'], 1200)
        self.assertEqual(result['storage']['disks'][0]['read_bytes_rate'], 20)

        reset = {'at': 1020, 'system': {'uptime': 920, 'cpu_total': 100, 'cpu_idle': 80},
                 'network': {'interfaces': [{'name': 'bond0', 'rx_bytes': 5}]},
                 'storage': {'disks': [{'name': 'sda', 'read_bytes': 5}]}}
        rates(reset, result)
        self.assertIsNone(reset['system']['cpu'])
        self.assertIsNone(reset['network']['interfaces'][0]['rx_bytes_rate'])
        self.assertIsNone(reset['storage']['disks'][0]['read_bytes_rate'])

    def test_health_conditions_have_distinct_warning_and_critical_states(self):
        data = {
            'fan': {'health': 'critical'},
            'system': {'cpu': 96, 'memory': 90, 'swap': 0, 'proxmox_service': 'active'},
            'hardware': {'ecc_corrected': 0, 'ecc_uncorrected': 0,
                         'power': [{'name': 'Status', 'sensor': '64h', 'status': 'ok',
                                    'entity': '10.1', 'detail': 'Presence detected'}],
                         'intrusion': []},
            'storage': {'disks': [], 'pools': [], 'raid': []},
            'network': {'interfaces': [], 'bonds': []},
        }
        result = conditions(data)
        self.assertEqual(result['sensor_warning'][0], False)
        self.assertEqual(result['sensor_critical'][0], True)
        self.assertEqual(result['cpu_warning'][0], False)
        self.assertEqual(result['cpu_critical'][0], True)
        self.assertEqual(result['memory_warning'][0], True)
        self.assertEqual(result['memory_critical'][0], False)
        self.assertEqual(result['power_64h'][0], False)

        data['hardware']['power'][0]['detail'] = ''
        self.assertIsNone(conditions(data)['power_64h'][0])

    def test_missing_sensors_are_unknown_not_false_alerts(self):
        result = conditions({'fan': {}, 'system': {}, 'hardware': {}, 'storage': {}, 'network': {}})
        self.assertIsNone(result['sensor_warning'][0])
        self.assertIsNone(result['sensor_critical'][0])
        self.assertIsNone(result['cpu_warning'][0])
        self.assertIsNone(result['cpu_critical'][0])
        self.assertIsNone(result['ecc'][0])
        self.assertIsNone(result['ecc_corrected'][0])

    def test_alert_and_recovery_are_persisted_through_shared_event_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Database(directory)
            alerts = Alerts(SimpleNamespace(), database)
            outbox = Outbox(database, cooldown=300)
            key = 'server_r710:temperature_cpu'
            value = {'status': 'Warning', 'metric': 'Temperatur CPU'}
            self.assertIsNone(alerts.observe(key, True, value, now=100, required=2))
            alert = alerts.observe(key, True, value, now=140, required=2)
            self.assertEqual(alert['kind'], 'ALERT')
            self.assertEqual(alert['device'], 'Dell PowerEdge R710')
            self.assertIsNone(alerts.observe(key, False, value, now=180))
            recovery = alerts.observe(key, False, value, now=220)
            self.assertEqual(recovery['kind'], 'RECOVERY')
            self.assertEqual([row['kind'] for row in database.events()], ['RECOVERY', 'ALERT'])
            outbox.stage(enabled=True)
            queued = database.db.execute(
                "SELECT status FROM notifications ORDER BY event_id").fetchall()
            self.assertEqual(queued, [('pending',), ('pending',)])
            database.close()


if __name__ == '__main__':
    unittest.main()
