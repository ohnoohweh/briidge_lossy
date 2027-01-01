#!/usr/bin/env python3
"""Add iOS runtime probe sources to a disposable, simulator-only Xcode project.

The caller must also pass -DOB_IPSERVER_SWIFT_PROBE to xcodebuild. Never run
this on a project used for device or release builds.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path


SOURCES = (
    ("71C700000000000000000001", "71C200000000000000000032", "PacketTunnelProvider.swift", None),
    ("71C700000000000000000002", "71C200000000000000000038", "ObstacleBridgePacketFlowBridge.swift", None),
    ("71C700000000000000000003", "71C700000000000000000103", "ObstacleBridgeSimulatorOverlayTestRuntime.swift", "ObstacleBridgeiOS"),
    ("71C700000000000000000004", "71C700000000000000000104", "ObstacleBridgeManagedLogFile.swift", "ObstacleBridgeCore"),
    ("71C700000000000000000005", "71C700000000000000000105", "ObstacleBridgePacketTunnelConfiguration.swift", "ObstacleBridgeAppleShared"),
)


def patch(text: str) -> str:
    for build_id, file_id, name, directory in SOURCES:
        entry = f'\t\t{build_id} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {file_id} /* {name} */; }};\n'
        if entry not in text:
            marker = '/* End PBXBuildFile section */\n'
            if marker not in text:
                raise ValueError('PBXBuildFile section missing')
            text = text.replace(marker, entry + marker, 1)
        if directory:
            ref = (f'\t\t{file_id} /* {name} */ = {{isa = PBXFileReference; '
                   f'lastKnownFileType = sourcecode.swift; name = {name}; '
                   f'path = "../../../../../swift/Sources/{directory}/{name}"; sourceTree = SOURCE_ROOT; }};\n')
            if ref not in text:
                marker = '/* End PBXFileReference section */\n'
                if marker not in text:
                    raise ValueError('PBXFileReference section missing')
                text = text.replace(marker, ref + marker, 1)
        elif f'{file_id} /* {name} */ = ' not in text:
            raise ValueError(f'provider source reference missing: {name}')
    pattern = (r'(?P<head>\t\t60796EDE19190F4100A9926B /\* Sources \*/ = \{\n'
               r'\t\t\tisa = PBXSourcesBuildPhase;\n\t\t\tbuildActionMask = 2147483647;\n'
               r'\t\t\tfiles = \(\n)(?P<body>.*?)(?P<tail>\t\t\t\);)')
    match = re.search(pattern, text, re.DOTALL)
    if not match:
        raise ValueError('app source phase missing')
    body = match.group('body')
    for build_id, _, name, _ in SOURCES:
        entry = f'\t\t\t\t{build_id} /* {name} in Sources */,\n'
        if entry not in body:
            body += entry
    return text[:match.start()] + match.group('head') + body + match.group('tail') + text[match.end():]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path, help='generated project.pbxproj')
    args = parser.parse_args()
    args.project.write_text(patch(args.project.read_text(encoding='utf-8')), encoding='utf-8')


if __name__ == '__main__':
    main()
