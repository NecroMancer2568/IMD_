import json
import base64

with open("results/semantic_debug/eve.json") as f:
    for line in f:
        try:
            event = json.loads(line)
            if event.get("event_type") == "http":
                b64 = event.get("payload", "")
                if b64:
                    raw = base64.b64decode(b64).decode(errors="ignore")
                    if "DROP" in raw:
                        print("FOUND HTTP EVENT WITH DROP!")
                        print("URL:", event.get("http", {}).get("url"))
                        print("Request body printable:", event.get("http", {}).get("request_body_printable"))
        except Exception as e:
            pass
