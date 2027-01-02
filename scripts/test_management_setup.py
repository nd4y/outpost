"""Owner setup workflow, using synthetic signed-document substitutes."""
import base64
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import management_setup as setup


class SetupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.writes = []
        self.saved = {}
        self.bad_preview = False
        self.drop = False
        self.base = dict(revision=1, notBefore=1, expiresUnix=4102444800, signature="signed")
        a, b, tenant = "a"*64, "b"*64, "c"*64
        domain = dict(domain="d"*64, repository="e"*64, epoch=1)
        for name, node in (("source", a), ("receiver", b)):
            self.stage(name, {**self.base, "format": "outpost-management-enrollment-1",
                              "node": node, "tenant": tenant, "domains": [domain],
                              "class": "trusted", "revoked": False})
        self.policy = dict(self.base, format="outpost-control-1", node=b, domains=[dict(trust=domain)],
                           nodes=[{"id": a, "class": "trusted"}, {"id": b, "class": "trusted", "endpoint": "<b>"}],
                           ingress=[dict(self.base, source=a, ingress=b, tenant=tenant, trust=domain)])
        self.stage("policy", self.policy)

    def stage(self, name, value):
        p = self.root / (name + ".json")
        p.write_text(json.dumps(value))
        p.chmod(0o600)

    def request(self, method, path, body=b""):
        if method == "GET":
            if path.endswith("/configuration"):
                value = dict(node="b"*64, revision=1, digest=setup.digest((self.root / "policy.json").read_bytes()))
            elif path.split("/")[-1] in self.saved:
                value = self.saved[path.split("/")[-1]]
            else:
                return 404, b'{"code":"UNAVAILABLE"}'
        else:
            doc = json.loads(body)
            self.assertEqual(doc["expectedRevision"], 0)
            sha = setup.digest(base64.b64decode(doc["document"]))
            op = doc["operationId"]
            if method == "POST":
                self.assertTrue(path.endswith("/configuration/preview"))
                value = dict(currentRevision=0, candidateRevision=1, node="b"*64,
                             candidateDigest="" if self.bad_preview else sha)
            else:
                if path.endswith("/configuration"):
                    self.assertEqual(doc["previewDigest"], sha)
                else:
                    self.assertNotIn("previewDigest", doc)
                self.writes.append(path.split("/")[-1])
                value = dict(operationId=op, state="COMPLETE", resultDigest=sha)
                self.saved[op] = value
                if self.drop:
                    self.drop = False
                    raise TimeoutError()
        return 200, json.dumps(value).encode()

    def form(self):
        code, page = setup.handle("GET", b"", "en", self.root, self.request)
        self.assertEqual(code, 200)
        self.assertIn("&lt;b&gt;", page)
        token = re.search('name="token" value="([0-9a-f]{64})"', page)[1]
        return ("token=" + token + "&confirm=yes").encode()

    def post(self, body):
        return setup.handle("POST", body, "ru", self.root, self.request)[0]

    def test_receipt_recovery(self):
        data = self.form()
        self.assertFalse(self.writes)
        self.drop = True
        self.assertEqual(self.post(data), 409)
        self.assertEqual(self.post(data), 200)
        self.assertEqual(self.post(data), 200)
        self.assertEqual(self.writes, ["enrollment", "enrollment", "configuration"])
        next(iter(self.saved.values()))["state"] = "ACTIVE"
        self.assertEqual(self.post(data), 409)

    def test_preview_must_match(self):
        self.bad_preview = True
        self.assertEqual(self.post(self.form()), 409)
        self.assertEqual(self.writes, ["enrollment", "enrollment"])

    def test_pins_and_confirmation(self):
        data = self.form()
        self.assertEqual(self.post(data.split(b"&")[0]), 403)
        self.policy["signature"] = "changed"
        self.stage("policy", self.policy)
        self.assertEqual(self.post(data), 403)
        self.policy["ingress"][0]["source"] = "f"*64
        self.stage("policy", self.policy)
        self.assertEqual(self.post(data), 409)
        self.assertFalse(self.writes)

    def test_inbox_permissions(self):
        data = self.form()
        p = self.root / "policy.json"
        p.chmod(0o644)
        self.assertEqual(self.post(data), 409)
        p.unlink()
        p.symlink_to(self.root / "source.json")
        self.assertEqual(self.post(data), 409)
        self.assertFalse(self.writes)


if __name__ == "__main__":
    unittest.main()
