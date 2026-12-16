#!/usr/bin/env python3
#
# verify_binary.py - part of the FDroid server tools
# Copyright (C) 2010-2014 Ciaran Gultnieks, ciaran@ciarang.com
# Copyright (C) 2013-2014 Daniel Martí <mvdan@mvdan.cc>
# Copyright (C) 2020-2025 Hans-Christoph Steiner <hans@eds.org>
# Copyright (C) 2025 Michael Pöhn <michael@poehn.at>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Verify that the unsigned APK matches the APK specified in binary/Binaries:."""

import re
import os
import sys
import logging
import argparse
import requests
import traceback
import tempfile
from fdroidserver import _, common, metadata, net, exception


def verify_binary_wrapper(appid, vercode, keep_binary_on_fail=False):
    app, build = metadata.get_single_build(appid, vercode)

    common.get_config()

    output_dir = 'unsigned'
    binaries_dir = os.path.join(output_dir, 'binaries')

    unsigned_apk = common.get_release_filename(app, build)
    if not os.path.isfile(os.path.join(output_dir, unsigned_apk)):
        raise FileNotFoundError(
            f"'{output_dir}/{unsigned_apk}' not found (build the binary before verifying it)."
        )

    if not (url := build.binary or app.Binaries):
        return

    # This is an app where we build from source, and
    # verify the APK contents against a developer's
    # binary. We get that binary now, and save it
    # alongside our built one in the 'unsigend'
    # directory.
    if not os.path.isdir(binaries_dir):
        os.makedirs(binaries_dir)
        logging.info(
            _(
                "Created directory for storing developer supplied reference binaries: '{path}'"
            ).format(path=binaries_dir)
        )
    if build.get('versionName'):
        url = url.replace('%v', build.versionName)
    elif '%v' in url:
        logging.error(f'"%v" used in {url}, versionName must be set!')
    url = url.replace('%c', str(build.versionCode))
    logging.info(_("...retrieving {url}").format(url=url))
    of = re.sub(r'\.apk$', '.binary.apk', common.get_release_filename(app, build))
    of = os.path.join(binaries_dir, of)
    try:
        net.download_file(url, local_filename=of)
    except requests.exceptions.HTTPError as e:
        raise exception.FDroidException(
            _('Downloading Binaries from %s failed.') % url
        ) from e

    # Now we check whether the build can be verified to
    # match the supplied binary or not. Should the
    # comparison fail, we mark this build as a failure
    # and remove everything from the unsigend folder.
    with tempfile.TemporaryDirectory() as tmpdir:
        unsigned_apk = os.path.join(output_dir, unsigned_apk)
        compare_result = common.verify_apks(of, unsigned_apk, tmpdir)
        if compare_result:
            if keep_binary_on_fail:
                logging.debug(_("skipped deleting binary"))
            else:
                logging.debug(_('removing %s'), unsigned_apk)
                os.remove(unsigned_apk)
                logging.debug(_('removing %s'), of)
                os.remove(of)
            compare_result = compare_result.split('\n')
            line_count = len(compare_result)
            compare_result = compare_result[:299]
            if line_count > len(compare_result):
                line_difference = line_count - len(compare_result)
                compare_result.append(_('%d more lines ...') % line_difference)
            compare_result = '\n'.join(compare_result)
            raise exception.FDroidException(
                _('compared built binary to supplied reference binary but failed'),
                compare_result,
            )
        else:
            logging.info(
                _('compared built binary to supplied reference binary successfully')
            )

        used_key = common.apk_signer_fingerprint(of)
        expected_keys = app['AllowedAPKSigningKeys']
        if used_key is None:
            logging.warn(_('reference binary missing signature'))
        elif len(expected_keys) == 0:
            logging.warn(
                _('AllowedAPKSigningKeys missing but reference binary supplied')
            )
        elif used_key not in expected_keys:
            if keep_binary_on_fail:
                logging.debug(_("skipped deleting binary"))
            else:
                logging.debug(_('removing %s'), unsigned_apk)
                os.remove(unsigned_apk)
                logging.debug(_('removing %s'), of)
                os.remove(of)
            raise exception.FDroidException(
                _(
                    'supplied reference binary signed with {signer} instead of expected {expected}'
                ).format(signer=used_key, expected=expected_keys)
            )
        else:
            logging.info(
                _('supplied reference binary has allowed signer {signer}').format(
                    signer=used_key
                )
            )


def main():
    parser = argparse.ArgumentParser(
        description=_("verify if build result is reproducible")
    )
    common.setup_global_opts(parser)
    parser.add_argument(
        "APPID:VERCODE",
        help=_(
            "applicationId with versionCode in the form APPID:VERCODE",
        ),
    )
    parser.add_argument(
        "--silent-fail",
        default=False,
        action="store_true",
        help=_(
            "don't exit with an error when there is no binary/Binaries metadata present"
        ),
    )
    parser.add_argument(
        "--keep-binary-on-fail",
        default=False,
        action="store_true",
        help=_(
            "don't delete binary file (APK) when verification fails",
        ),
    )
    metadata.add_metadata_arguments(parser)
    options = common.parse_args(parser)

    try:
        appid, vercode = common.split_pkg_arg(options.__dict__['APPID:VERCODE'])
        verify_binary_wrapper(
            appid,
            vercode,
            keep_binary_on_fail=options.keep_binary_on_fail,
        )
    except Exception as e:
        if options.verbose:
            logging.error(traceback.format_exc())
        else:
            logging.error(e)
        sys.exit(1)


if __name__ == "__main__":
    main()
