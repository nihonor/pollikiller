"""Write the release version into the application file. Used by the build workflow.

    python tools/stamp_version.py 1.0.42
"""
import re
import sys

path = "repo-malware-scanner.py"
version = sys.argv[1]
if not re.fullmatch(r"\d+(\.\d+){1,3}", version):
    sys.exit("not a version number: %r" % version)
text = open(path, encoding="utf-8").read()
new, count = re.subn(r'^APP_VERSION = "[^"]*"', 'APP_VERSION = "%s"' % version, text, count=1, flags=re.M)
if count != 1:
    sys.exit("APP_VERSION line not found in %s" % path)
open(path, "w", encoding="utf-8", newline="\n").write(new)
print("stamped", version)
