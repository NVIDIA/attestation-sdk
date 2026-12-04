# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import sys
import xml.etree.ElementTree as ET

# CTest can report a failed GoogleTest setup as a skip.
report = ET.parse(sys.argv[1])
skipped = [
    case.attrib["name"]
    for case in report.iter("testcase")
    if case.find("skipped") is not None
]
if skipped:
    raise SystemExit(f"{len(skipped)} tests skipped; first: {skipped[0]}")
