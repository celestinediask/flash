"""Dhan live market feed (WebSocket, version 2): the last traded price of each subscribed instrument, kept in memory.

Dhan pushes a ticker packet whenever an instrument trades, so the app subscribes once and reads the latest price
without calling the REST API (which is rate limited to about one request a second per endpoint).
"""
import json
import struct
import threading
import time

import websocket  # websocket-client

WSS = "wss://api-feed.dhan.co"
TICKER = 15  # subscribe request code: ticker packets (last traded price)
BATCH = 100  # instruments per subscribe message
SEG_NAMES = {0: "IDX_I", 1: "NSE_EQ", 2: "NSE_FNO", 3: "NSE_CURRENCY", 4: "BSE_EQ", 5: "MCX_COMM",
             7: "BSE_CURRENCY", 8: "BSE_FNO"}
DISCONNECT = {805: "too many websocket connections", 806: "Data API subscription not active",
              807: "access token expired", 808: "invalid client id", 809: "authentication failed"}


class DhanFeed:
    def __init__(self, client_id, token_fn):
        self.client_id, self.token_fn = client_id, token_fn
        self.lock = threading.Lock()
        self.prices = {}    # (segment name, security id) -> (price, time received)
        self.wanted = set()  # instruments to keep subscribed (re-sent after every reconnect)
        self.ws = None
        self.is_open = False
        self.delay = 1
        self.started = False

    def start(self):
        with self.lock:
            if self.started:
                return
            self.started = True
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            token = self.token_fn()
            if not token:  # no access token yet: wait for the user to give one
                time.sleep(30)
                continue
            url = f"{WSS}?version=2&token={token}&clientId={self.client_id}&authType=2"
            self.ws = websocket.WebSocketApp(url, on_open=self._on_open, on_message=self._on_message,
                                             on_error=self._on_error, on_close=self._on_close)
            self.ws.run_forever(ping_interval=20, ping_timeout=10)
            self.is_open = False
            time.sleep(self.delay)  # reconnect with backoff: 1, 2, 4 ... 60 seconds
            self.delay = min(self.delay * 2, 60)

    def _send_subscribe(self, keys):
        for i in range(0, len(keys), BATCH):
            batch = keys[i:i + BATCH]
            self.ws.send(json.dumps({"RequestCode": TICKER, "InstrumentCount": len(batch),
                                     "InstrumentList": [{"ExchangeSegment": s, "SecurityId": sid} for s, sid in batch]}))

    def _on_open(self, ws):
        self.is_open, self.delay = True, 1
        with self.lock:
            keys = sorted(self.wanted)
        if keys:
            self._send_subscribe(keys)

    def subscribe(self, seg, sid):
        key = (seg, str(sid))
        with self.lock:
            if key in self.wanted:
                return
            self.wanted.add(key)
        if self.is_open:
            try:
                self._send_subscribe([key])
            except Exception:  # sent again when the connection is back
                pass

    def quote(self, seg, sid, wait=3.0):
        """{price, age} (age in seconds since the last trade) or None if no price arrives within `wait` seconds."""
        key = (seg, str(sid))
        self.subscribe(seg, sid)
        self.start()
        end = time.time() + wait
        while True:
            hit = self.prices.get(key)
            if hit:
                return {"price": hit[0], "age": int(time.time() - hit[1])}
            if time.time() >= end:
                return None
            time.sleep(0.1)

    def _on_message(self, ws, data):
        if not isinstance(data, (bytes, bytearray)) or len(data) < 10:
            return
        code = data[0]
        if code in (2, 4) and len(data) >= 12:  # 2 = ticker, 4 = quote (both start with the last traded price)
            _, _, seg, sid, ltp = struct.unpack("<BHBIf", data[:12])
            name = SEG_NAMES.get(seg)
            if name and ltp > 0:
                self.prices[(name, str(sid))] = (round(float(ltp), 2), time.time())
        elif code == 50:  # server disconnect notice
            _, _, _, _, msg = struct.unpack("<BHBIH", data[:10])
            print("dhan feed disconnected:", DISCONNECT.get(msg, msg), flush=True)

    def _on_error(self, ws, err):
        print("dhan feed error:", err, flush=True)

    def _on_close(self, ws, code, msg):
        self.is_open = False
