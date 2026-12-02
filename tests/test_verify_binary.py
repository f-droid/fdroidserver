#!/usr/bin/env python3

import glob
import os
import shutil
import textwrap
import unittest
import zipfile

from pathlib import Path
from unittest import mock

from fdroidserver import common, exception, verify_binary
from .shared_test_code import mkdtemp

basedir = Path(__file__).resolve().parent

APPID = "info.guardianproject.urzip"
VERSIONCODE = 100
SOURCE_APK = os.path.join(basedir, 'urzip.apk')
UNSIGNED_APK = f'unsigned/{APPID}_{VERSIONCODE}.apk'


@mock.patch(
    'fdroidserver.net.download_file',
    lambda _ignored, local_filename: shutil.copy(SOURCE_APK, local_filename),
)
class VerifyBinaryTest(unittest.TestCase):

    def setUp(self):
        self._td = mkdtemp()
        self.testdir = self._td.name
        os.chdir(self.testdir)
        common.get_config()
        if 'diffoscope' in common.config:
            del common.config['diffoscope']

        os.mkdir('repo')
        os.mkdir('metadata')
        os.mkdir('unsigned')
        Path(f'metadata/{APPID}.yml').write_text(
            textwrap.dedent(
                f"""
                AllowedAPKSigningKeys:
                  - 7eabd8c15de883d1e82b5df2fd4f7f769e498078e9ad6dc901f0e96db77ceac3
                Builds:
                  - versionCode: {VERSIONCODE}
                    versionName: "1.0"
                    binary: https://f.gg/urzip-copy.apk
                """
            )
        )

    def tearDown(self):
        self._td.cleanup()
        common.config = None

    def test_verifies(self):
        with (
            zipfile.ZipFile(SOURCE_APK, 'r') as apk,
            zipfile.ZipFile(UNSIGNED_APK, 'w') as testapk,
        ):
            for info in apk.infolist():
                if not info.filename.startswith('META-INF/'):
                    testapk.writestr(info, apk.read(info.filename))
        verify_binary.verify_binary_wrapper(APPID, VERSIONCODE)
        self.assertEqual(
            [f'unsigned/binaries/{APPID}_{VERSIONCODE}.binary.apk'],
            sorted(glob.glob('unsigned/binaries/*.apk')),
            f"Expect reference binary '{APPID}_{VERSIONCODE}.binary.apk' to remain in 'unsigned/binaries' directory after successful verification.",
        )

    def test_failed(self):
        with (
            zipfile.ZipFile(SOURCE_APK, 'r') as apk,
            zipfile.ZipFile(UNSIGNED_APK, 'w') as testapk,
        ):
            for info in apk.infolist():
                if not info.filename.startswith('META-INF/'):
                    testapk.writestr(info, apk.read(info.filename))
            testapk.writestr('badfile', apk.read(info.filename))
        with self.assertRaises(
            exception.FDroidException,
            msg=f"Expected '{UNSIGNED_APK}' to fail verification.",
        ):
            verify_binary.verify_binary_wrapper(APPID, VERSIONCODE)
        self.assertEqual(
            0,
            len(glob.glob('unsigned/binaries/*.apk')),
            f"Expect reference binary 'unsigned/binaries/{APPID}_{VERSIONCODE}.binary.apk' gets deleted when verification fails.",
        )

    def test_failed_keep_keep_on_fail_true(self):
        with (
            zipfile.ZipFile(SOURCE_APK, 'r') as apk,
            zipfile.ZipFile(UNSIGNED_APK, 'w') as testapk,
        ):
            for info in apk.infolist():
                if not info.filename.startswith('META-INF/'):
                    testapk.writestr(info, apk.read(info.filename))
            testapk.writestr('badfile', apk.read(info.filename))
        with self.assertRaises(
            exception.FDroidException,
            msg=f"Expected '{UNSIGNED_APK}' to fail verification.",
        ):
            verify_binary.verify_binary_wrapper(
                APPID, VERSIONCODE, keep_binary_on_fail=True
            )
        self.assertEqual(
            [f'unsigned/binaries/{APPID}_{VERSIONCODE}.binary.apk'],
            sorted(glob.glob('unsigned/binaries/*.apk')),
            f"Expect reference binary '{APPID}_{VERSIONCODE}.binary.apk' to remain in unsigned/binaries directory after verifying fails, with 'keep_binary_on_fail=True'.",
        )
