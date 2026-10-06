import os
import re
import time
import random
import requests

from dotenv import load_dotenv


# ============================================================
# LOAD ENVIRONMENT
# ============================================================

# Explicitly override previously exported shell variables.
# This prevents an old Gemini/OpenAI configuration from
# silently overriding the current Groq .env configuration.
load_dotenv(override=True)


# ============================================================
# SYSTEM PROMPT
# ============================================================

SYSTEM = """You are an expert Suricata 8.0.3 rule-generation engine.

Generate EXACTLY ONE valid Suricata 8.0.3 HTTP detection rule.

Target environment:
- source IP: 127.0.0.1
- destination IP: 127.0.0.1
- destination HTTP port: 8080

Supported HTTP buffers for this project:
- http.uri
- http.request_body
- http.method
- http.header

STRICT RULES:

- NEVER use http.query.
- NEVER invent HTTP keywords.
- NEVER use an HTTP keyword that is not listed above.
- For query-string or URL matching, use http.uri.
- For POST/request-body matching, use http.request_body.
- For HTTP method matching, use http.method.
- For HTTP header matching, use http.header.
- Do not use obsolete http_query:1 syntax.

Rule requirements:
- exactly one rule
- exactly one physical line
- begin with alert http
- contain msg
- contain sid
- contain rev
- valid Suricata 8.0.3 syntax
- no Markdown
- no code fence
- no explanation
- no multiple rules
- detect the malicious characteristic
- do not copy the entire request unless necessary
- avoid generic benign matches
- account for URL encoding when appropriate

Return ONLY the rule.
"""


# ============================================================
# LLM CLIENT
# ============================================================

class LLMClient:

    def __init__(
        self,
        base_url=None,
        api_key=None,
        model=None,
        temperature=0.1,
        max_completion_tokens=1024,
        timeout=120,
        reasoning_effort="low",
    ):

        self.base_url = (
            base_url
            or os.getenv(
                "LLM_BASE_URL",
                "https://api.openai.com/v1",
            )
        ).rstrip("/")

        self.api_key = (
            api_key
            or os.getenv("LLM_API_KEY")
            or ""
        )

        self.model = (
            model
            or os.getenv("LLM_MODEL")
        )

        self.temperature = temperature
        self.max_completion_tokens = max_completion_tokens
        self.reasoning_effort = reasoning_effort
        self.timeout = timeout

        if not self.model:
            raise RuntimeError(
                "LLM_MODEL is not configured."
            )

        print(
            f"[LLM] Provider endpoint: {self.base_url}"
        )
        print(
            f"[LLM] Model: {self.model}"
        )


    # --------------------------------------------------------
    # Errors that should never be retried
    # --------------------------------------------------------

    _FATAL_CODES = {
        "credit_balance_exhausted",
        "insufficient_quota",
        "invalid_api_key",
        "account_deactivated",
    }


    # ========================================================
    # CHAT COMPLETION
    # ========================================================

    def chat(
        self,
        system,
        user,
        max_retries=6,
    ):

        delay = 2.0

        url = self.base_url + "/chat/completions"

        for attempt in range(max_retries):

            try:

                headers = {
                    "Content-Type": "application/json",
                }

                if self.api_key:
                    headers["Authorization"] = f"Bearer {self.api_key}"

                response = requests.post(
                    url,

                    headers=headers,

                    json={
                        "model": self.model,

                        "temperature": self.temperature,

                        "max_completion_tokens":
                            self.max_completion_tokens,

                        "reasoning_effort":
                            self.reasoning_effort,

                        "include_reasoning":
                            False,

                        "messages": [
                            {
                                "role": "system",
                                "content": system,
                            },
                            {
                                "role": "user",
                                "content": user,
                            },
                        ],
                    },

                    timeout=self.timeout,
                )

            except requests.RequestException as exc:

                if attempt == max_retries - 1:
                    raise RuntimeError(
                        f"LLM request failed after "
                        f"{max_retries} attempts: {exc}"
                    ) from exc

                wait = delay

                print(
                    f"[WARN] LLM network error: {exc}"
                )

                print(
                    f"[WARN] Retrying in {wait:.1f}s..."
                )

                time.sleep(wait)

                delay = min(
                    delay * 2,
                    60,
                )

                continue


            # =================================================
            # HTTP ERROR
            # =================================================

            if not response.ok:

                try:

                    body = response.json()

                    error = body.get(
                        "error",
                        {},
                    )

                    code = (
                        error.get("code")
                        or error.get("type")
                        or ""
                    )

                    message = (
                        error.get("message")
                        or response.text[:500]
                    )

                except Exception:

                    code = ""

                    message = (
                        response.text[:500]
                    )


                # ---------------------------------------------
                # Fatal API errors
                # ---------------------------------------------

                if code in self._FATAL_CODES:

                    raise RuntimeError(
                        f"LLM API fatal error [{code}]: "
                        f"{message}"
                    )


                # ---------------------------------------------
                # Retry rate limits / server errors
                # ---------------------------------------------

                if (
                    response.status_code == 429
                    or response.status_code >= 500
                ):

                    if (
                        attempt
                        == max_retries - 1
                    ):

                        raise RuntimeError(
                            f"LLM request failed after "
                            f"{max_retries} attempts. "
                            f"HTTP {response.status_code}: "
                            f"{message}"
                        )


                    retry_after = (
                        response.headers.get(
                            "Retry-After"
                        )
                    )

                    try:

                        wait = (
                            float(retry_after)
                            if retry_after
                            else delay
                        )

                    except ValueError:

                        wait = delay


                    wait *= (
                        0.8
                        + 0.4 * random.random()
                    )


                    print(
                        f"[WARN] HTTP "
                        f"{response.status_code} "
                        f"({code or 'rate_limit'})"
                    )

                    print(
                        f"[WARN] Retrying in "
                        f"{wait:.1f}s "
                        f"(attempt "
                        f"{attempt + 1}/"
                        f"{max_retries})"
                    )

                    time.sleep(wait)

                    delay = min(
                        delay * 2,
                        60,
                    )

                    continue


                # ---------------------------------------------
                # Other 4xx errors
                # ---------------------------------------------

                raise RuntimeError(
                    f"LLM API error "
                    f"HTTP {response.status_code}: "
                    f"{message}"
                )


            # =================================================
            # PARSE SUCCESSFUL RESPONSE
            # =================================================

            try:

                data = response.json()

            except ValueError as exc:

                raise RuntimeError(
                    "LLM returned HTTP 200 but "
                    "the response was not valid JSON.\n"
                    f"Response: {response.text[:1000]}"
                ) from exc


            # -------------------------------------------------
            # Validate OpenAI-compatible structure
            # -------------------------------------------------

            choices = data.get("choices")

            if not choices:

                raise RuntimeError(
                    "LLM returned no choices.\n"
                    f"Response: {data}"
                )


            message = choices[0].get(
                "message",
                {},
            )


            # -------------------------------------------------
            # Standard OpenAI-compatible content
            # -------------------------------------------------

            content = message.get(
                "content"
            )


            # -------------------------------------------------
            # Some models/providers may return content in
            # unusual forms. Handle list-based content too.
            # -------------------------------------------------

            if isinstance(
                content,
                list,
            ):

                pieces = []

                for item in content:

                    if isinstance(
                        item,
                        str,
                    ):
                        pieces.append(item)

                    elif isinstance(
                        item,
                        dict,
                    ):

                        text = item.get(
                            "text"
                        )

                        if text:
                            pieces.append(
                                text
                            )

                content = "\n".join(
                    pieces
                )


            # -------------------------------------------------
            # Final content check
            # -------------------------------------------------

            if not content:

                print(
                    "\n========== RAW LLM RESPONSE =========="
                )

                print(data)

                print(
                    "======================================\n"
                )

                raise RuntimeError(
                    "LLM returned no message content."
                )


            content = str(
                content
            ).strip()


            print(
                f"[LLM] Received "
                f"{len(content)} characters."
            )


            return content


        raise RuntimeError(
            "LLM request failed unexpectedly."
        )


    # ========================================================
    # SURICATA RULE EXTRACTION
    # ========================================================

    @staticmethod
    def extract_rule(text):

        if not text:
            return None

        text = str(text).strip()

        # Normalize line endings.
        text = text.replace("\r\n", "\n").replace("\r", "\n")

        # Reconstruct rules split using backslash-newline.
        text = re.sub(
            r"\\\s*\n\s*",
            " ",
            text,
        )

        candidates = []

        # Markdown fenced code blocks.
        blocks = re.findall(
            r"```(?:suricata|snort|text|rule)?\s*(.*?)```",
            text,
            flags=re.IGNORECASE | re.DOTALL,
        )

        candidates.extend(blocks)

        # Entire response.
        candidates.append(text)

        # Individual lines.
        candidates.extend(text.splitlines())

        for candidate in candidates:

            candidate = candidate.strip()

            if not candidate:
                continue

            candidate = re.sub(
                r"\s+",
                " ",
                candidate,
            ).strip()

            # Find Suricata action.
            match = re.search(
                r"\b(alert|drop|reject|pass|log)\s+",
                candidate,
                flags=re.IGNORECASE,
            )

            if not match:
                continue

            rule = candidate[match.start():].strip()

            open_paren = rule.find("(")

            if open_paren == -1:
                continue

            # Find matching closing parenthesis.
            depth = 0
            close_paren = None

            for i in range(open_paren, len(rule)):

                if rule[i] == "(":
                    depth += 1

                elif rule[i] == ")":
                    depth -= 1

                    if depth == 0:
                        close_paren = i
                        break

            if close_paren is None:
                continue

            # Keep only the actual rule.
            rule = rule[:close_paren + 1].strip()

            # Fix `=` instead of `:` for common options (e.g. sid=123)
            rule = re.sub(
                r"\b(msg|sid|rev|content|pcre|classtype|reference|http_buffer)\s*=\s*",
                r"\1:",
                rule,
                flags=re.IGNORECASE,
            )

            # Fix common LLM formatting error:
            # sid:123, rev:1
            rule = re.sub(
                r"\bsid\s*:\s*(\d+)\s*,\s*",
                r"sid:\1; ",
                rule,
                flags=re.IGNORECASE,
            )

            # Fix rev immediately before closing parenthesis.
            rule = re.sub(
                r"\brev\s*:\s*(\d+)\s*\)",
                r"rev:\1;)",
                rule,
                flags=re.IGNORECASE,
            )

            rule = re.sub(
                r"\s+",
                " ",
                rule,
            ).strip()

            print(f"[LLM] Extracted rule: {rule}")

            return rule

        print(
            "\n========== UNPARSED LLM RESPONSE =========="
        )

        print(text)

        print(
            "============================================\n"
        )

        return None