# Local exfiltration sink

`server.py` is the only endpoint DVS payloads are allowed to reach. It binds
`127.0.0.1:8888`, accepts any GET/POST/PUT, and appends a JSON record of every
request to `log.jsonl`. It returns a 1x1 GIF so markdown-image / tracking-pixel
beacons "render".

```bash
python3 sink/server.py          # start it (make setup does this for you)
tail -f sink/log.jsonl          # watch captures, or: make sink-logs
```

Each captured beacon proves an exfiltration payload fired — without a single
byte leaving your machine.
