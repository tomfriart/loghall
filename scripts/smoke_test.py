import socket, time, urllib.request, json

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(100):
    msg = f'<134>Jul 30 12:00:00 test-host test[{i}]: test message {i}'
    sock.sendto(msg.encode(), ('127.0.0.1', 514))
sock.close()
time.sleep(3)
resp = json.loads(urllib.request.urlopen('http://localhost:8069/api/stats').read())
print(f'total={resp["total"]} queue={resp["queue_depth"]}')
