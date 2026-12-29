"""Run only inside a fresh network namespace. Loopback stands in for the WAN."""
import os
import socket
import subprocess
from panel import meter

if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
    raise SystemExit('Use unshare --net first')
subprocess.run(['ip','link','set','lo','up'], check=True)
original = meter.rules
meter.rules = lambda *a: original(*a).replace('oifname != "lo"', 'oifname "lo"')
ids = {1:15001,2:15002}
meter.sample(ids)
with socket.socket() as server:
    server.bind(('127.0.0.1',0))
    server.listen()
    server.settimeout(5)
    child = os.fork()
    if child == 0:
        os.setuid(ids[1])
        with socket.create_connection(server.getsockname(), timeout=4) as client:
            client.sendall(b'a'*2048)
            assert client.recv(4096,socket.MSG_WAITALL) == b'b'*4096
        os._exit(0)
    peer,_ = server.accept()
    with peer:
        assert peer.recv(2048,socket.MSG_WAITALL) == b'a'*2048
        peer.sendall(b'b'*4096)
    assert os.waitpid(child,0)[1] == 0
samples = meter.sample(ids)
assert samples[1][1]>=2048 and samples[1][2]>=4096, samples
assert samples[2][1:]==(0,0),samples
assert meter.sample({1:15001})[1][1] >= 2048
print('Isolated nftables upload, download, UID separation and retention OK')
