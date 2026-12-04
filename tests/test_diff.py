import io, unittest
from contextlib import redirect_stdout
from pqc_diff.cli import main
from pqc_diff.diff import scan_diff

DIFF = """diff --git a/app/keys.py b/app/keys.py
--- a/app/keys.py
+++ b/app/keys.py
@@ -10,2 +10,5 @@ def make():
-    key = old()
+    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
     unchanged = 1
+    k2 = ec.generate_private_key(ec.SECP256R1())  # pqc-ok: legacy peer, ticket 12
+    kem = MLKEM768()
+    jwt.encode(p, k, algorithm="ES256")
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1,2 @@
+We used to use RSA.generate here.
diff --git a/old.py b/old.py
--- a/old.py
+++ /dev/null
@@ -1 +0,0 @@
-RSA.generate(2048)
"""


class T(unittest.TestCase):
    def test_added_lines_only(self):
        f = scan_diff(DIFF.splitlines())
        self.assertEqual([(x.file, x.line, x.rule) for x in f], [("app/keys.py", 10, "PQD001"), ("app/keys.py", 14, "PQD006")])

    def test_docs_opt_in(self):
        self.assertEqual(len(scan_diff(DIFF.splitlines(), include_docs=True)), 3)

    def test_hybrid_not_flagged(self):
        d = "+++ b/x.conf\n@@ -0,0 +1 @@\n+ssl_ecdh_curve X25519MLKEM768;\n"
        self.assertEqual(scan_diff(d.splitlines()), [])

    def test_cli_exit(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".diff", delete=False) as fh:
            fh.write(DIFF)
        try:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--diff-file", fh.name]), 1)
                self.assertEqual(main(["--diff-file", fh.name, "--warn-only"]), 0)
        finally:
            os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
