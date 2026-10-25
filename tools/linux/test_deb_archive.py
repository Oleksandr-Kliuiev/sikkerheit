import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('test_deb_archive',Path(__file__).with_name('deb_archive.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


def ar_item(name,data):
    header=(name+'/').ljust(16)+'0'.ljust(12)+'0'.ljust(6)+'0'.ljust(6)+'100644'.ljust(8)+str(len(data)).ljust(10)+'`\n'
    return header.encode()+data+(b'\n' if len(data)%2 else b'')


class Archives(unittest.TestCase):
    def archive(self,unsafe=None):
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w:xz') as out:
            for name in ('.','./opt','./usr','./usr/lib','./usr/lib/systemd','./usr/lib/systemd/system','./opt/sikkerheit','./opt/sikkerheit/agent'):
                t=tarfile.TarInfo(name);t.type=tarfile.DIRTYPE;t.mode=0o755;out.addfile(t)
            name=unsafe or './opt/sikkerheit/agent/agent.dll';t=tarfile.TarInfo(name);t.mode=0o644;t.size=7;out.addfile(t,io.BytesIO(b'payload'))
        return b'!<arch>\n'+ar_item('debian-binary',b'2.0\n')+ar_item('control.tar.xz',b'control-unchanged')+ar_item('data.tar.xz',data.getvalue())
    def test_shared_ancestors_removed_and_payload_control_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'test.deb';p.write_bytes(self.archive())
            self.assertEqual(sorted(m.SHARED),m.without_shared_directories(p))
            items=m.members(p.read_bytes());self.assertEqual(b'control-unchanged',items[1][2])
            with tarfile.open(fileobj=io.BytesIO(items[2][2])) as data:
                names={Path(t.name).as_posix() for t in data};self.assertNotIn('opt',names);self.assertNotIn('usr/lib/systemd/system',names)
                self.assertIn('opt/sikkerheit',names);self.assertEqual(b'payload',data.extractfile('./opt/sikkerheit/agent/agent.dll').read())
    def test_traversal_refused_without_replacing_original(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'test.deb';original=self.archive('../foreign');p.write_bytes(original)
            with self.assertRaises(ValueError):m.without_shared_directories(p)
            self.assertEqual(original,p.read_bytes())
    def test_truncated_archive_refused(self):
        with self.assertRaises(ValueError):m.members(self.archive()[:-8])


if __name__=='__main__':unittest.main()
