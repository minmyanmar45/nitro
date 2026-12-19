#!/usr/bin/env python3
"""Local, credential-free readiness check used by the source installer."""
import argparse
import json
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.request


def listener(pid):
    """Read actual service arguments, including preserved systemd drop-ins."""
    words=Path('/proc',str(pid),'cmdline').read_bytes().decode().split('\0')
    if 'web' not in words:
        raise ValueError('Nitro service MainPID is not running the web console.')
    parser=argparse.ArgumentParser(add_help=False)
    parser.add_argument('--host',default='127.0.0.1')
    parser.add_argument('--port',type=int,default=9090)
    parser.add_argument('--cert',default='')
    args,_=parser.parse_known_args(words[words.index('web')+1:])
    host={'0.0.0.0':'127.0.0.1','::':'::1'}.get(args.host,args.host)
    if ':' in host:host='['+host+']'
    return ('https' if args.cert else 'http')+'://'+host+':'+str(args.port)


def check(url,timeout=3):
    # This local probe sends no credentials. A supplied/self-signed origin cert
    # was already loaded and matched with its key by the installer preflight.
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    with opener.open(url+'/',timeout=timeout) as response:
        page=response.read(262144)
        if response.status!=200 or b'<title>Nitro Defense In Depth</title>' not in page:
            raise ValueError('Listener did not return the Nitro login page.')
    try:
        response=opener.open(url+'/api/me',timeout=timeout)
    except urllib.error.HTTPError as error:response=error
    with response:
        data=json.loads(response.read(65536))
        if response.code!=401 or data.get('authenticated') is not False:
            raise ValueError('Listener did not return the expected unauthenticated API response.')


def wait(pid,timeout=45):
    deadline=time.monotonic()+timeout;error='Service has not started.'
    while time.monotonic()<deadline:
        try:
            url=listener(pid);check(url,timeout=min(3,max(.1,deadline-time.monotonic())))
            return url
        except (OSError,ValueError,urllib.error.URLError) as exc:
            error=str(exc)
        time.sleep(.5)
    raise RuntimeError('Nitro readiness check failed: '+error)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pid',type=int,required=True)
    parser.add_argument('--timeout',type=float,default=45)
    args=parser.parse_args()
    try:print('Readiness verified:',wait(args.pid,args.timeout))
    except RuntimeError as exc:parser.exit(1,str(exc)+'\n')
