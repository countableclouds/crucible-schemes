"""Policy/outcome checks; real cgroup controls are a separate Linux exercise."""
import unittest
from crucible_schemes.feasibility import Limits, assess


class FeasibilityTests(unittest.TestCase):
    def setUp(self):
        self.limit = Limits(1)
        self.properties = {
            "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
            "ExecMainStartTimestampMonotonic": "1000000",
            "ExecMainExitTimestampMonotonic": "1100000",
            "MemoryPeak": "10485760", "MemoryMax": str(self.limit.memory_bytes),
            "MemorySwapMax": "0", "TasksMax": "16", "TasksCurrent": "0",
            "CPUAffinity": "0", "PrivateNetwork": "yes", "NoNewPrivileges": "yes",
            "User": "501", "CPUUsageNSec": "1000000"}

    def test_success_describes_only_an_observation(self):
        result = assess(self.properties, self.limit)
        self.assertEqual(result['status'], 'completed-within-envelope')
        self.assertEqual(result['worker_wall_seconds'], 0.1)
        self.assertNotIn('secure', result)

    def test_missing_or_unlimited_accounting_cannot_pass(self):
        for field in ('MemoryPeak', 'ExecMainStartTimestampMonotonic'):
            for value in (None, 'infinity', '[not set]', str(2**64-1)):
                with self.subTest(field=field, value=value):
                    self.assertEqual(assess({**self.properties, field:value}, self.limit)['status'], 'inconclusive')

    def test_enforcement_is_checked(self):
        for field, value in (('User','0'), ('MemorySwapMax','infinity'),
                             ('CPUAffinity','0 1'), ('PrivateNetwork','no'),
                             ('MemoryMax','infinity'), ('TasksMax','100')):
            with self.subTest(field=field):
                self.assertEqual(assess({**self.properties,field:value}, self.limit)['status'], 'inconclusive')

    def test_time_and_memory_failures_are_not_discarded(self):
        for changed, expected in (
            ({'Result':'timeout'}, 'timeout'),
            ({'Result':'oom-kill'}, 'memory-limit'),
            ({'ExecMainExitTimestampMonotonic':'3000000'}, 'timeout'),
            ({'MemoryPeak':str(self.limit.memory_bytes+1)}, 'memory-limit'),
            ({'ExecMainStatus':'1'}, 'worker-failed'),
            ({'TasksCurrent':'1'}, 'remaining-processes'),
        ):
            with self.subTest(changed=changed):
                self.assertEqual(assess({**self.properties, **changed}, self.limit)['status'], expected)
        self.assertEqual(assess(self.properties, self.limit, supervisor_timeout=True)['status'], 'timeout')

    def test_limits_are_bounded_and_do_not_accept_boolean_integers(self):
        for value in (0, True, float('nan'), float('inf'), 301):
            with self.assertRaises(ValueError): Limits(value)
        for kwargs in ({'memory_bytes':True}, {'cpu':-1}, {'tasks':10000}, {'output_bytes':2**40}):
            with self.assertRaises(ValueError): Limits(1, **kwargs)


if __name__ == '__main__':
    unittest.main()
