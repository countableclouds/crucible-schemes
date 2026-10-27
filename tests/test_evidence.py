import gzip
from pathlib import Path
import tempfile
import unittest
from crucible_schemes.evidence import bytes_from,compress,json_from


class EvidenceTests(unittest.TestCase):
    def test_compression_preserves_original_bytes_and_digest_input(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"receipt.json";raw=b'{"count": 123}\n';p.write_bytes(raw)
            out=compress(p)
            self.assertFalse(p.exists());self.assertEqual(bytes_from(p),raw)
            self.assertEqual(json_from(out),{"count":123})

    def test_decompressed_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"large.gz";p.write_bytes(gzip.compress(b'x'*10000))
            with self.assertRaises(ValueError):bytes_from(p,100)

    def test_duplicate_keys_rejected_after_decompression(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.gz";p.write_bytes(gzip.compress(b'{"x":1,"x":2}'))
            with self.assertRaises(ValueError):json_from(p)


if __name__=="__main__":unittest.main()
