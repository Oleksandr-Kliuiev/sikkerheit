"""Own bounded loopback echo peers for tests and native transport qualification only."""
import socket
import threading


class Echo:
    def __init__(self, answer=None, timeout=1):
        self.answer = answer
        self.timeout = timeout
        self.count = 0
        self.stopped = threading.Event()
        self.socket = socket.socket(); self.socket.bind(('127.0.0.1', 0)); self.socket.listen(8)
        self.socket.settimeout(0.05); self.port = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True); self.thread.start()
        self.children = []

    def serve(self):
        while not self.stopped.is_set():
            try: connection, _ = self.socket.accept()
            except socket.timeout: continue
            except OSError: return
            self.count += 1
            child = threading.Thread(target=self.reply, args=(connection,), daemon=True)
            self.children.append(child); child.start()

    def reply(self, connection):
        try:
            with connection:
                connection.settimeout(self.timeout)
                data = bytearray()
                while True:
                    chunk = connection.recv(8192)
                    if not chunk: break
                    data.extend(chunk)
                connection.sendall(data if self.answer is None else self.answer)
        except OSError: pass

    def close(self):
        self.stopped.set(); self.socket.close(); self.thread.join(timeout=1)
        for child in self.children: child.join(timeout=2)

