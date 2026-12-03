
import os
import json
import httpx

from dotenv import load_dotenv

load_dotenv()

OLLAMA_URL = os.environ["OLLAMA_URL"].rstrip("/")
OLLAMA_MODEL = os.environ["OLLAMA_MODEL"]


def llm_json(system_prompt, data, schema):

    response = httpx.post(
        f"{OLLAMA_URL}/api/chat",
        json={
            "model": OLLAMA_MODEL,
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt
                },
                {
                    "role": "user",
                    "content": json.dumps(
                        data,
                        ensure_ascii=False
                    )
                }
            ],
            "format": schema,
            "think": False,
            "stream": False,
            "keep_alive": "30m",
            "options": {
                "temperature": 0,
                "num_ctx": 8192,
                "num_predict": 800
                "num_thread":8
            }
        },
        timeout=240
    )

    response.raise_for_status()

    result = response.json()

    return json.loads(result["message"]["content"])
