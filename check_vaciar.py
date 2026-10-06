import json
import base64

with open("results/semantic_debug/eve.json") as f:
    for line in f:
        try:
            event = json.loads(line)
            if event.get("event_type") == "http" and "vaciar.jsp" in event.get("http", {}).get("url", ""):
                b64 = event.get("payload", "")
                if b64:
                    raw = base64.b64decode(b64).decode(errors="ignore")
                    print(f"POST to vaciar.jsp:\n{raw}\n---")
                else:
                    print(f"POST to vaciar.jsp (NO PAYLOAD LOGGED)")
        except Exception as e:
            pass
