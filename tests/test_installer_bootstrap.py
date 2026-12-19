"""Run the standalone bootstrap against local archives through a fake downloader."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from nitro import __version__

ROOT=Path(__file__).resolve().parents[1]


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name);self.bin=self.base/'bin';self.bin.mkdir()
        self.script=self.base/'nitro-install.sh';shutil.copyfile(ROOT/'nitro-install.sh',self.script)
        curl=self.bin/'curl';curl.write_text('#!/bin/bash\nwhile (($#));do case "$1" in https:*) printf "%s" "$1" > "$URL_TRACE";; -o) shift;target="$1";;esac;shift;done\ncp "$ARCHIVE" "$target"\n');curl.chmod(0o755)
        self.env={**os.environ,'PATH':str(self.bin)+':'+os.environ['PATH'],'ARCHIVE':str(self.base/'archive.tar.gz'),'URL_TRACE':str(self.base/'url'),'TRACE':str(self.base/'executed')}
        self.env.pop('NITRO_VERSION',None);self.env.pop('NITRO_SHA256',None)

    def tearDown(self):self.tmp.cleanup()

    def archive(self,extra=None):
        with tarfile.open(self.env['ARCHIVE'],'w:gz') as archive:
            info=tarfile.TarInfo('release/deploy/install-console.sh');body=b'#!/bin/bash\nprintf "%s\\n" "$@" > "$TRACE"\n';info.size=len(body);archive.addfile(info,io.BytesIO(body))
            info=tarfile.TarInfo('release/nitro');info.type=tarfile.DIRTYPE;archive.addfile(info)
            if extra:archive.addfile(extra,io.BytesIO(b'x') if extra.size else None)

    def run_bootstrap(self):return subprocess.run(['bash',str(self.script),'--dry-run','--no-packages','--no-firewall'],env=self.env,capture_output=True,text=True,timeout=10)

    def test_default_is_stable_release_and_flags_are_preserved(self):
        self.archive();result=self.run_bootstrap();self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue((self.base/'url').read_text().endswith('/v'+__version__))
        self.assertEqual((self.base/'executed').read_text().splitlines(),['--dry-run','--no-packages','--no-firewall'])

    def test_checksum_is_checked_before_execution(self):
        self.archive();self.env['NITRO_SHA256']='0'*64;result=self.run_bootstrap()
        self.assertNotEqual(result.returncode,0);self.assertFalse((self.base/'executed').exists())
        self.env['NITRO_SHA256']=hashlib.sha256(Path(self.env['ARCHIVE']).read_bytes()).hexdigest().upper()
        result=self.run_bootstrap();self.assertEqual(result.returncode,0,result.stderr)

    def test_traversal_and_symlinks_are_never_extracted_or_executed(self):
        for kind in ['traversal','symlink']:
            info=tarfile.TarInfo('release/../escape' if kind=='traversal' else 'release/link')
            if kind=='traversal':info.size=1
            else:info.type=tarfile.SYMTYPE;info.linkname='/etc/passwd'
            self.archive(info);result=self.run_bootstrap();self.assertNotEqual(result.returncode,0);self.assertFalse((self.base/'executed').exists());self.assertFalse((self.base/'escape').exists())
