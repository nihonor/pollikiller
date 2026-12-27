"""Run the tests and, on GitHub Actions, show each failure as an annotation on the run."""
import os
import sys
import unittest

here = os.path.dirname(os.path.abspath(__file__))
suite = unittest.defaultTestLoader.discover(here, pattern="test_*.py")
result = unittest.TextTestRunner(verbosity=2).run(suite)
if os.environ.get("GITHUB_ACTIONS"):
    for test, trace in result.failures + result.errors:
        text = trace.strip().splitlines()
        message = " | ".join(text[-6:]).replace("%", "%25").replace("\r", "").replace("\n", "%0A")
        print("::error title=%s on %s::%s" % (test.id().split(".", 1)[-1], sys.platform, message[:900]))
sys.exit(0 if result.wasSuccessful() else 1)
