import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from deputy_chain.core import DeputyChain, external_id_quality, shannon_entropy
from deputy_chain.cli import main

PROD = "111122223333"
VENDOR = "999988887777"
UUID = "3f9c2a7e-8b1d-4e6f-9a2c-5d7e1f0b4a68"


def role(name, trust, actions=None, boundary=None, account=PROD):
    r = {"arn": f"arn:aws:iam::{account}:role/{name}", "account": account,
         "name": name,
         "trust_policy": {"Statement": trust},
         "identity_policies": [{"Statement": [
             {"Effect": "Allow", "Action": a, "Resource": res}
             for a, res in (actions or [])]}]}
    if boundary:
        r["permission_boundary"] = {"Statement": [
            {"Effect": "Allow", "Action": boundary, "Resource": "*"}]}
    return r


def cross(ext=None, op="StringEquals", principal=None):
    st = {"Effect": "Allow",
          "Principal": {"AWS": principal or f"arn:aws:iam::{VENDOR}:role/agent"},
          "Action": "sts:AssumeRole"}
    if ext is not None:
        st["Condition"] = {op: {"sts:ExternalId": ext}}
    return [st]


def snap(*roles):
    return {"accounts": [{"id": PROD}, {"id": VENDOR}], "roles": list(roles)}


def codes(report):
    return {f["code"] for f in report["findings"]}


class TestExternalIdQuality(unittest.TestCase):
    def test_uuid_is_strong(self):
        self.assertEqual(external_id_quality(UUID), [])

    def test_short_dictionary_id_weak(self):
        self.assertTrue(external_id_quality("backup123"))

    def test_account_id_weak(self):
        self.assertTrue(any("account id" in r for r in
                            external_id_quality(PROD, role_account=PROD)))

    def test_numeric_enumerable(self):
        self.assertTrue(any("numeric" in r for r in
                            external_id_quality("1234567890123456")))

    def test_entropy_orders_random_above_repeated(self):
        self.assertGreater(shannon_entropy("aB3$xY9!qW"), shannon_entropy("aaaaaaaaaa"))


class TestTrustFindings(unittest.TestCase):
    def test_missing_external_id(self):
        r = DeputyChain(snap(role("v", cross()))).analyze()
        self.assertIn("CD001", codes(r))

    def test_strong_external_id_clean(self):
        r = DeputyChain(snap(role("v", cross(UUID)))).analyze()
        self.assertNotIn("CD001", codes(r)); self.assertNotIn("CD004", codes(r))

    def test_root_principal_flagged(self):
        r = DeputyChain(snap(role("v", cross(UUID, principal=f"arn:aws:iam::{VENDOR}:root")))).analyze()
        self.assertIn("CD010", codes(r))

    def test_stringlike_wildcard_external_id(self):
        r = DeputyChain(snap(role("v", cross("acme-*", op="StringLike")))).analyze()
        self.assertIn("CD003", codes(r))

    def test_reused_external_id(self):
        r = DeputyChain(snap(role("a", cross(UUID)), role("b", cross(UUID)))).analyze()
        self.assertIn("CD005", codes(r))

    def test_unique_external_ids_not_reuse(self):
        r = DeputyChain(snap(role("a", cross(UUID)),
                             role("b", cross("b7e41c90-2f5a-4d83-a6e1-9c0d3f72b815")))).analyze()
        self.assertNotIn("CD005", codes(r))

    def test_ifexists_bypass(self):
        r = DeputyChain(snap(role("v", cross(UUID, op="StringEqualsIfExists")))).analyze()
        self.assertIn("CD006", codes(r))

    def test_wildcard_principal_critical(self):
        r = DeputyChain(snap(role("v", [{"Effect": "Allow", "Principal": "*",
                                         "Action": "sts:AssumeRole"}]))).analyze()
        self.assertIn("CD002", codes(r))

    def test_service_no_source(self):
        r = DeputyChain(snap(role("v", [{"Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sts:AssumeRole"}]))).analyze()
        self.assertIn("CD007", codes(r))

    def test_service_pinned_source_clean(self):
        r = DeputyChain(snap(role("v", [{"Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole",
            "Condition": {"ArnEquals": {"aws:SourceArn": "arn:aws:s3:::my-bucket"},
                          "StringEquals": {"aws:SourceAccount": PROD}}}]))).analyze()
        self.assertNotIn("CD007", codes(r)); self.assertNotIn("CD008", codes(r))

    def test_service_wildcard_source_arn(self):
        r = DeputyChain(snap(role("v", [{"Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sts:AssumeRole",
            "Condition": {"ArnLike": {"aws:SourceArn": "arn:aws:sns:*:999988887777:*"}}}]))).analyze()
        self.assertIn("CD008", codes(r))

    def test_oidc_missing_sub(self):
        r = DeputyChain(snap(role("ci", [{"Effect": "Allow",
            "Principal": {"Federated": f"arn:aws:iam::{PROD}:oidc-provider/token.actions.githubusercontent.com"},
            "Action": "sts:AssumeRoleWithWebIdentity"}]))).analyze()
        self.assertIn("CD009", codes(r))

    def test_oidc_pinned_sub_clean(self):
        r = DeputyChain(snap(role("ci", [{"Effect": "Allow",
            "Principal": {"Federated": f"arn:aws:iam::{PROD}:oidc-provider/token.actions.githubusercontent.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {
                "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main",
                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]))).analyze()
        self.assertNotIn("CD009", codes(r))

    def test_deny_blocks_edge(self):
        trust = cross() + [{"Effect": "Deny",
                            "Principal": {"AWS": f"arn:aws:iam::{VENDOR}:role/agent"},
                            "Action": "sts:AssumeRole"}]
        dc = DeputyChain(snap(role("v", trust)))
        self.assertFalse(any(e.exploitable for e in dc.edges))
        self.assertEqual(dc.analyze()["findings"], [])


class TestPathsAndWhatIf(unittest.TestCase):
    def _laundering(self):
        admin = role("admin", [{"Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{PROD}:role/vendor"},
            "Action": "sts:AssumeRole"}], actions=[("*", "*")])
        vendor = role("vendor", cross(), actions=[
            ("sts:AssumeRole", f"arn:aws:iam::{PROD}:role/admin")])
        return DeputyChain(snap(vendor, admin))

    def test_trust_laundering_path_to_admin(self):
        r = self._laundering().analyze()
        self.assertIn("CD011", codes(r))
        self.assertTrue(any(p["is_admin"] and p["hops"] == 2
                            for p in r["attack_paths"]))

    def test_strong_external_id_breaks_path(self):
        admin = role("admin", [{"Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{PROD}:role/vendor"},
            "Action": "sts:AssumeRole"}], actions=[("*", "*")])
        vendor = role("vendor", cross(UUID), actions=[
            ("sts:AssumeRole", f"arn:aws:iam::{PROD}:role/admin")])
        r = DeputyChain(snap(vendor, admin)).analyze()
        self.assertEqual(r["attack_paths"], [])

    def test_what_if_ranks_fix(self):
        r = self._laundering().analyze()
        self.assertTrue(r["what_if_fixes"])
        self.assertGreaterEqual(r["what_if_fixes"][0]["paths_eliminated"], 1)

    def test_boundary_escape(self):
        admin = role("admin", [{"Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{PROD}:role/dev"},
            "Action": "sts:AssumeRole"}], actions=[("*", "*")])
        dev = role("dev", cross(UUID), actions=[
            ("sts:AssumeRole", f"arn:aws:iam::{PROD}:role/admin"),
            ("s3:GetObject", "*")], boundary=["s3:GetObject", "sts:AssumeRole"])
        r = DeputyChain(snap(dev, admin)).analyze()
        self.assertIn("CD012", codes(r))

    def test_cycle_does_not_hang(self):
        a = role("a", cross(), actions=[("sts:AssumeRole", f"arn:aws:iam::{PROD}:role/b")])
        b = role("b", [{"Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{PROD}:role/a"},
                        "Action": "sts:AssumeRole"}],
                 actions=[("sts:AssumeRole", f"arn:aws:iam::{PROD}:role/a"),
                          ("*", "*")])
        r = DeputyChain(snap(a, b)).analyze()
        self.assertTrue(any(p["target_name"] == "b" for p in r["attack_paths"]))

    def test_sample_dataset(self):
        path = os.path.join(os.path.dirname(__file__), "..", "samples", "sample_org.json")
        with open(path) as fh:
            r = DeputyChain(json.load(fh)).analyze()
        for expected in ("CD001", "CD002", "CD003", "CD005", "CD007",
                         "CD008", "CD009", "CD010", "CD011", "CD012"):
            self.assertIn(expected, codes(r), expected)
        self.assertTrue(any(p["is_admin"] for p in r["attack_paths"]))
        # safe-vendor (strong unique ExternalId, no chaining) is not an entry path
        self.assertFalse(any("safe-vendor" in c for p in r["attack_paths"]
                             for c in p["chain"]))

    def test_cli_fail_on_gate(self):
        path = os.path.join(os.path.dirname(__file__), "..", "samples", "sample_org.json")
        self.assertEqual(main(["analyze", path, "--json", "--fail-on", "critical"]), 2)
        self.assertEqual(main(["analyze", path, "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
