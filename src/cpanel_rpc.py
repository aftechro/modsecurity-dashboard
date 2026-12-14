#!/usr/bin/python3
"""Private root RPC entry point; invoked only by authenticated panel CGI."""
import json, os, sys
from panels.cpanel import CPanel
if __name__ == '__main__':
    try:
        if os.geteuid()!=0: raise ValueError('Root management process required')
        raw=sys.stdin.buffer.read(131073)
        if len(raw)>131072: raise ValueError('Request exceeds 128 KiB')
        req=json.loads(raw)
        if req.get('admin')!='root': raise ValueError('This experimental WHM adapter requires the root account')
        print(json.dumps(CPanel().dispatch(req)))
    except Exception as error:
        print(json.dumps({'ok':False,'error':str(error)}));sys.exit(1)
