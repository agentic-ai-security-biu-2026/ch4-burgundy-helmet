"""policyc: compile English AI-agent governance policies into enforced controls."""
import sys

if sys.version_info < (3, 11):
    sys.exit("policyc needs Python 3.11 or later; this is " + sys.version.split()[0])
