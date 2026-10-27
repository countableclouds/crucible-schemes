from pathlib import Path
import tempfile
import unittest
from crucible_schemes import catalogue as c
from crucible_schemes.scaffold import create


class ScaffoldTests(unittest.TestCase):
    def test_new_scheme_can_inspect_unlisted_tuple_with_honest_gaps(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);create("new-kem","New KEM",root)
            d=c.construction("new-kem",root=root)
            row=c.select(d,parameters={"n":17});result=c.costs(d,row)
            self.assertIsNone(result["communication"]["fresh_exchange_bytes"])
            self.assertIsNone(result["sizes_bytes"]["private_key"])
            self.assertEqual(result["correctness"]["status"],"not-assessed")
            self.assertEqual(c.validate_all(root)[0]["stages"],0)
            with self.assertRaises(FileExistsError):create("new-kem","Different",root)

    def test_specification_changes_do_not_silently_reuse_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);create("new-kem","New KEM",root)
            (root/"schemes/new-kem/constructions/draft-1/specification.txt").write_text("Changed construction")
            with self.assertRaisesRegex(ValueError,"pinned identity"):c.construction("new-kem",root=root)


if __name__=="__main__":unittest.main()
