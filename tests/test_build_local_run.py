#!/usr/bin/env python3

import unittest

from pathlib import Path

from fdroidserver import build_local_run, exception, metadata

basedir = Path(__file__).resolve().parent


class BuildLocalRunTest(unittest.TestCase):
    def test_validate_build_artifacts_debuggable(self):
        with self.assertRaises(exception.BuildException):
            build_local_run.validate_build_artifacts({}, {}, str(basedir / 'urzip.apk'))

    def test_validate_build_artifacts_non_apk(self):
        """Smoke check of this function with a non-APK package."""
        apkfile = str(basedir / 'Norway_bouvet_europe_2.obf.zip')
        build_local_run.validate_build_artifacts({}, {}, apkfile)

    def test_validate_build_artifacts_versionName_in_metadata(self):
        """Smoke check of this function with a valid APK."""
        build_local_run.validate_build_artifacts(
            metadata.App({'id': 'org.dyndns.fules.ck'}),
            metadata.Build({'versionCode': 20, 'versionName': 'v1.6pre2'}),
            str(basedir / 'org.dyndns.fules.ck_20.apk'),
        )

    def test_validate_build_artifacts_without_versionName(self):
        """Smoke check of this function with no versionName set in metadata."""
        app = metadata.App({'id': 'org.dyndns.fules.ck'})
        build = metadata.Build({'versionCode': 20})
        build_local_run.validate_build_artifacts(
            app, build, str(basedir / 'org.dyndns.fules.ck_20.apk')
        )
