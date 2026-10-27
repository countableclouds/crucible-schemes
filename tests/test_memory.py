import unittest
from crucible_schemes.memory import parse_massif


def snapshot(n,heap,stack,extra=0):
    return f"snapshot={n}\ntime={n*100}\nmem_heap_B={heap}\nmem_heap_extra_B={extra}\nmem_stacks_B={stack}\nheap_tree=empty\n"


class MemoryTests(unittest.TestCase):
    def test_simultaneous_peak_not_sum_of_separate_peaks(self):
        value=parse_massif("time_unit: B\n"+snapshot(0,1000,20)+snapshot(1,10,900))
        self.assertEqual(value["observed_peak_bytes"],1020)
        self.assertEqual(value["component_observed_maxima"]["mem_stacks_B"],900)
        self.assertNotEqual(value["observed_peak_bytes"],1900)

    def test_allocator_estimate_is_explicit(self):
        value=parse_massif("time_unit: B\n"+snapshot(0,100,20,16))
        self.assertEqual(value["observed_peak_bytes"],136)
        self.assertEqual(value["peak_snapshot"]["mem_heap_extra_B"],16)

    def test_malformed_traces_rejected(self):
        cases=["", "time_unit: ms\n"+snapshot(0,1,1),
               "time_unit: B\nsnapshot=0\nmem_heap_B=5\n",
               "time_unit: B\n"+snapshot(0,-1,5),
               "time_unit: B\n"+snapshot(0,1,1)+snapshot(0,2,2),
               "time_unit: B\n"+snapshot(0,1,1)+"mem_heap_B=2\n"]
        for text in cases:
            with self.subTest(text=text),self.assertRaises(ValueError):parse_massif(text)


if __name__=="__main__":unittest.main()
