import json
import base64

with open("results/semantic_debug/eve.json") as f:
    for line in f:
        try:
            event = json.loads(line)
            if event.get("event_type") == "alert" and event["alert"]["signature_id"] == 99200005:
                body = event.get("http", {}).get("request_body_printable", "")
                print(f"HTTP BODY: {body}")
                b64 = event.get("payload", "")
                if b64:
                    print(f"RAW PAYLOAD: {base64.b64decode(b64)}")
        except Exception as e:
            pass
