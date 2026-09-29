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

SYSTEM = """You are an expert Suricata IDS rule engineer.

Generate exactly ONE valid Suricata 8 detection rule.

Requirements:
- The output must contain exactly one rule.
- The rule must begin with: alert
- Use HTTP sticky buffers when appropriate, such as:
  http.uri
  http.query
  http.request_body
  http.header
- Avoid overly broad matches that create false positives.
- Include a unique sid.
- Include rev:1.
- The rule must be syntactically valid Suricata 8 syntax.

IMPORTANT:
Return ONLY the Suricata rule.
Do not provide explanations.
Do not provide a rationale.
Do not use Markdown.
Do not use code fences.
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
        )

        self.model = (
            model
            or os.getenv("LLM_MODEL")
        )

        self.temperature = temperature
        self.max_completion_tokens = max_completion_tokens
        self.reasoning_effort = reasoning_effort
        self.timeout = timeout

        if not self.api_key:
            raise RuntimeError(
                "LLM_API_KEY is not configured."
            )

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

                response = requests.post(
                    url,

                    headers={
                        "Authorization":
                            f"Bearer {self.api_key}",

                        "Content-Type":
                            "application/json",
                    },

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
                        "Groq/OpenAI-compatible API "
                        f"fatal error [{code}]: "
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


        # ----------------------------------------------------
        # Normalize common model formatting
        # ----------------------------------------------------

        text = text.replace(
            "\r\n",
            "\n",
        )

        text = text.replace(
            "\r",
            "\n",
        )


        # ----------------------------------------------------
        # 1. Extract fenced code blocks
        # ----------------------------------------------------

        blocks = re.findall(
            r"```(?:suricata|snort|text)?\s*"
            r"(.*?)```",

            text,

            flags=(
                re.IGNORECASE
                | re.DOTALL
            ),
        )


        candidates = []


        # Prefer fenced blocks.
        for block in blocks:

            candidates.extend(
                block.splitlines()
            )


        # Also inspect the entire response.
        candidates.extend(
            text.splitlines()
        )


        # ----------------------------------------------------
        # 2. Inspect every line
        # ----------------------------------------------------

        for line in candidates:

            line = line.strip()


            if not line:
                continue


            # Remove Markdown bullets.
            line = re.sub(
                r"^(?:[-*•])\s+",
                "",
                line,
            )


            # Remove numbered bullets.
            line = re.sub(
                r"^\d+[.)]\s+",
                "",
                line,
            )


            # Remove common labels.
            line = re.sub(
                r"^(?:suricata\s+rule|"
                r"rule)\s*:\s*",
                "",
                line,
                flags=re.IGNORECASE,
            )


            # ------------------------------------------------
            # Valid Suricata action
            # ------------------------------------------------

            if re.match(
                r"^(alert|drop|reject|pass|log)"
                r"\s+",
                line,
                flags=re.IGNORECASE,
            ):

                # A Suricata rule must have an action,
                # header and option section.
                #
                # We deliberately do NOT attempt to fully
                # validate syntax here. That is the job of
                # validator.py / Suricata itself.

                if "(" in line and ")" in line:

                    return line.strip()


        # ----------------------------------------------------
        # Nothing could be extracted
        # ----------------------------------------------------

        print(
            "\n========== UNPARSED LLM RESPONSE =========="
        )

        print(text)

        print(
            "============================================\n"
        )


        return None