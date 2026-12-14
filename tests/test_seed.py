"""Run against an installed Python wheel."""

import hashlib
import json
import unittest
from pathlib import Path

import remoteconf


def seed(rate=42, secret=False):
    form = json.loads((Path(__file__).parent / "forms/before-generic.json").read_text())
    form["mounts"][1]["empty"] = {}
    form["mounts"][0]["secret"] = secret
    payload = {
        "form": form,
        "raw": {"limits": {"rate": rate}, "teams": {}},
        "state": "s1",
        "versions": {},
        "confirmed_ms": 1,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    payload["sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(payload).encode()


class SeedTest(unittest.TestCase):
    def test_snapshot(self):
        value = remoteconf.load_seed(seed(), max_age_ms=None)
        self.assertEqual(value, {"limits": {"rate": 42}, "teams": {}})

    def test_invalid_seeds(self):
        for data in (
            b"{}",
            seed().replace(b"42", b"43"),
            seed("bad"),
            seed(secret=True),
        ):
            with self.assertRaises(ValueError):
                remoteconf.load_seed(data, max_age_ms=None)

    def test_age(self):
        with self.assertRaises(ValueError):
            remoteconf.load_seed(seed(), max_age_ms=1000)
        self.assertRaises(TypeError, remoteconf.load_seed, seed())


if __name__ == "__main__":
    unittest.main()
