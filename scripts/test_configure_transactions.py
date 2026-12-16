# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""scripts/configure_iya_sts.py's Iya-Transaction-ID handling, against a stubbed HTTP layer.

In product mode iya-sts refuses a marked /admin-api operation without a transaction identifier
(400 transaction_required). These tests hold that a marked call carries a fresh identifier
created with the same token, an unmarked call carries none, and that with no index or a refused
create the call still goes, without the header. Runs under pytest or as `python3 <this file>`.
"""
import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
for candidate in (HERE, HERE.parent / "scripts"):
    if (candidate / "configure_iya_sts.py").exists():
        sys.path.insert(0, str(candidate))
        break

import configure_iya_sts as configure  # noqa: E402

BASE = "https://sts.test"
INDEX = {
    "operations": [
        {"method": "GET", "path": "/admin-api", "operationId": "getIndex", "transaction": None},
        {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "addRoleMember", "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "setUserPassword", "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/applications/create", "operationId": "createApplication", "transaction": None},
    ]
}


class Stub:
    """Records every request and answers like iya-sts with transactions.enforce on."""

    def __init__(self, index=INDEX, create="ok", enforce=True):
        self.index = index
        self.create = create
        self.enforce = enforce
        self.calls = []
        self.issued = []

    def __call__(self, url, ca, method="GET", headers=None, body=None):
        headers = dict(headers or {})
        self.calls.append({"url": url, "method": method, "headers": headers, "body": json.loads(body) if body else None})
        path = url[len(BASE):]
        if method == "GET" and path == "/admin-api":
            if self.index is None:
                raise RuntimeError("GET /admin-api answered 500")
            return {"status": 200, "body": self.index}
        if path == "/admin-api/transactions":
            if self.create == "forbidden":
                raise RuntimeError('POST /admin-api/transactions answered 403: {"error": "transaction_forbidden"}')
            identifier = f"txn-{len(self.issued) + 1}"
            self.issued.append({"id": identifier, "token": headers.get("authorization"), "operation": json.loads(body)["operation"]})
            return {"status": 201, "body": {"ok": True, "transactionId": identifier, "statusHandle": "handle", "type": "api"}}
        marked = any(row["transaction"] and row["path"] == path for row in (self.index or INDEX)["operations"])
        if marked and self.enforce and "Iya-Transaction-ID" not in headers:
            return {"status": 400, "body": {"ok": False, "error": "transaction_required"}}
        return {"status": 200, "body": {"ok": True}}

    def posts_to(self, path):
        return [call for call in self.calls if call["url"] == BASE + "/admin-api" + path]


class TransactionIdTests(unittest.TestCase):
    def test_marked_call_carries_header_and_unmarked_does_not(self):
        stub = Stub()
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        self.assertTrue(calls.post("/roles/add-member", {"role": "SSF_MANAGE"}, "T1")["body"]["ok"])
        self.assertTrue(calls.post("/applications/create", {"application": "x"}, "T1")["body"]["ok"])
        self.assertEqual(stub.posts_to("/roles/add-member")[0]["headers"].get("Iya-Transaction-ID"), "txn-1")
        self.assertNotIn("Iya-Transaction-ID", stub.posts_to("/applications/create")[0]["headers"])
        self.assertEqual(stub.issued, [{"id": "txn-1", "token": "Bearer T1", "operation": "addRoleMember"}])

    def test_identifier_and_handle_are_never_printed(self):
        stub = Stub()
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            calls.post("/roles/add-member", {}, "T1")
            calls.post("/users/set-password", {}, "T1")
        self.assertNotIn("txn-", printed.getvalue())
        self.assertNotIn("handle", printed.getvalue())

    def test_index_is_read_once(self):
        stub = Stub()
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        calls.post("/roles/add-member", {}, "T1")
        calls.post("/applications/create", {}, "T1")
        self.assertEqual(len([c for c in stub.calls if c["url"] == BASE + "/admin-api"]), 1)

    def test_fresh_identifier_per_call_with_the_calling_token(self):
        stub = Stub()
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        calls.post("/roles/add-member", {"member": "a"}, "T1")
        calls.post("/roles/add-member", {"member": "b"}, "T1")
        calls.post("/users/set-password", {"user": "u"}, "T2")
        sent = [call["headers"]["Iya-Transaction-ID"] for call in stub.calls if "Iya-Transaction-ID" in call["headers"]]
        self.assertEqual(sent, ["txn-1", "txn-2", "txn-3"])
        self.assertEqual([item["token"] for item in stub.issued], ["Bearer T1", "Bearer T1", "Bearer T2"])
        self.assertEqual(stub.issued[2]["operation"], "setUserPassword")

    def test_no_index_falls_back_to_no_header(self):
        stub = Stub(index=None, enforce=False)
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        self.assertTrue(calls.post("/roles/add-member", {}, "T1")["body"]["ok"])
        self.assertNotIn("Iya-Transaction-ID", stub.posts_to("/roles/add-member")[0]["headers"])
        self.assertEqual(stub.posts_to("/transactions"), [])

    def test_refused_create_falls_back_to_no_header(self):
        stub = Stub(create="forbidden", enforce=False)
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        self.assertTrue(calls.post("/roles/add-member", {}, "T1")["body"]["ok"])
        self.assertNotIn("Iya-Transaction-ID", stub.posts_to("/roles/add-member")[0]["headers"])

    def test_transaction_required_fails_with_the_way_out(self):
        stub = Stub(create="forbidden", enforce=True)
        calls = configure.TransactionalCalls(BASE, None, request=stub)
        with self.assertRaises(SystemExit) as raised:
            calls.post("/roles/add-member", {}, "T1")
        message = str(raised.exception)
        self.assertIn("rcbj/iya-sts#2761", message)
        self.assertIn("transactions.enforce", message)
        self.assertIn("warn", message)


if __name__ == "__main__":
    unittest.main()
