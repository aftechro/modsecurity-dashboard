"""Read explicit Nginx includes without flattening files for editing."""
import re,glob
from pathlib import Path

def expand(path,max_files=48,max_bytes=1024*1024):
    seen=set();files=[];chunks=[];size=0
    def visit(path,depth=0):
        nonlocal size
        path=Path(path).resolve()
        if path in seen or depth>8 or len(files)>=max_files or not path.is_file():return
        seen.add(path);raw=path.read_text(errors='replace');size+=len(raw)
        if size>max_bytes:raise ValueError('Nginx include tree exceeds its diagnostic size limit')
        files.append(str(path));chunks.append(raw)
        for value in re.findall(r'(?m)^\s*include\s+([^;]+);',raw):
            value=value.strip().strip('"\x27')
            if '$' in value:continue
            target=Path(value);target=target if target.is_absolute() else Path('/etc/nginx')/target
            for matched in sorted(glob.glob(str(target))):visit(matched,depth+1)
    visit(path)
    return '\n'.join(chunks),files
