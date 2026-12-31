"""Tell a chat or another program about each block. The network must never slow down the watcher."""
import json
import queue
import threading
import urllib.request
from urllib.parse import urlsplit


class Notifier:
    def __init__(self, url, opener=urllib.request.urlopen):
        parts = urlsplit(url)
        if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("--notify needs an https address")
        # Discord reads "content"; Slack, Mattermost, Rocket.Chat and most others read "text".
        self.field = "content" if (parts.hostname or "").endswith("discord.com") else "text"
        self.url, self.open, self.waiting = url, opener, queue.Queue(maxsize=100)
        threading.Thread(target=self._work, daemon=True).start()

    def __call__(self, message):
        try:
            self.waiting.put_nowait(message)
        except queue.Full:
            pass

    def _work(self):
        while True:
            message = self.waiting.get()
            request = urllib.request.Request(self.url, json.dumps({self.field: message}).encode(),
                                             {"Content-Type": "application/json", "User-Agent": "atalaya"})
            try:
                self.open(request, timeout=10).close()
            except (OSError, ValueError):
                pass                   # the block is already done and logged; a lost message is not a reason to stop
            finally:
                self.waiting.task_done()
