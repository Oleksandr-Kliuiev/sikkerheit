"""Remove shared directory entries from Debian data archives without changing package-owned files."""
import io
from pathlib import PurePosixPath
import tarfile

SHARED={'.','opt','usr','usr/lib','usr/lib/systemd','usr/lib/systemd/system','etc','etc/xdg','etc/xdg/autostart',
        'usr/share','usr/share/applications','usr/share/icons','usr/share/icons/hicolor'}


def members(raw):
    if not raw.startswith(b'!<arch>\n'):raise ValueError('Invalid Debian ar archive')
    pos=8;out=[]
    while pos<len(raw):
        header=raw[pos:pos+60]
        if len(header)!=60 or header[58:]!=b'`\n':raise ValueError('Invalid ar header')
        name=header[:16].decode('ascii').strip().rstrip('/')
        size=int(header[48:58]);pos+=60
        if size<0 or pos+size>len(raw):raise ValueError('Truncated ar member')
        out.append((name,header,raw[pos:pos+size]));pos+=size+(size%2)
    return out


def without_shared_directories(path):
    items=members(path.read_bytes());removed=[];found=False;result=bytearray(b'!<arch>\n')
    for name,header,data in items:
        if name.startswith('data.tar'):
            if found:raise ValueError('Duplicate data archive')
            found=True;target=io.BytesIO()
            mode='w:xz' if name.endswith('.xz') else 'w:gz' if name.endswith('.gz') else 'w' if name=='data.tar' else None
            if mode is None:raise ValueError('Unsupported Debian compression')
            with tarfile.open(fileobj=io.BytesIO(data),mode='r:*') as src,tarfile.open(fileobj=target,mode=mode,format=tarfile.GNU_FORMAT) as dst:
                for entry in src:
                    rel=PurePosixPath(entry.name)
                    if rel.is_absolute() or '..' in rel.parts:raise ValueError('Unsafe Debian path')
                    if rel.as_posix() in SHARED or entry.isdir() and rel.as_posix().startswith('usr/share/icons/hicolor/'):
                        if not entry.isdir():raise ValueError('Shared ancestor must be a directory')
                        removed.append(rel.as_posix());continue
                    if not (entry.isdir() or entry.isfile()):raise ValueError('Unexpected data member')
                    dst.addfile(entry,src.extractfile(entry) if entry.isfile() else None)
            data=target.getvalue();header=header[:48]+str(len(data)).ljust(10).encode('ascii')+header[58:]
        result.extend(header);result.extend(data)
        if len(data)%2:result.extend(b'\n')
    if not found:raise ValueError('Missing data archive')
    temporary=path.with_suffix(path.suffix+'.safe')
    with temporary.open('xb') as out:out.write(result)
    temporary.replace(path)
    return sorted(removed)
