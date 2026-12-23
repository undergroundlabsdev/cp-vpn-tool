# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
import os
import unittest

# The gateway scripts source /etc/profile.d/CP.sh, which sets FWDIR to the real
# one. On a Check Point machine, tests that run those scripts with stub commands
# would then read the machine's real VPN logs, and the stubs would write fake
# debug lines into them. Such tests are skipped there; the rest still run.
ON_CHECK_POINT = os.path.exists("/etc/profile.d/CP.sh")
not_on_check_point = unittest.skipIf(
    ON_CHECK_POINT, "runs gateway scripts with stub commands, which /etc/profile.d/CP.sh "
                    "would point at this machine's real VPN logs")
